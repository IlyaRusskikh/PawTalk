//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func openTestCheckpointWire(t *testing.T, mailbox relayDeviceMailbox, staging *os.Root, expected relaySQLiteCheckpointRequest,
	requirePaused func(relayHostBinding) error) (net.Conn, <-chan error) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		defer server.Close()
		done <- serveRelayCheckpointCapture(t.Context(), server, mailbox, staging, relayCheckpointWirePolicy{
			stateBinding: expected.StateBinding, maxBrokerBytes: 1024, maxAttachments: 2, requirePaused: requirePaused,
		})
	}()
	return client, done
}

func testCheckpointWireRequest(t *testing.T, client net.Conn, secret [32]byte,
	expected relaySQLiteCheckpointRequest) relayCheckpointWireRequest {
	t.Helper()
	body, err := readRelayCheckpointFrame(client, relayCheckpointRequestLimit)
	if err != nil {
		t.Fatal(err)
	}
	var challenge relayCheckpointChallenge
	if err := json.Unmarshal(body, &challenge); err != nil {
		t.Fatal(err)
	}
	mac, err := relayCheckpointChallengeMAC(secret, expected.Binding, expected.StateBinding, challenge.Nonce)
	if err != nil || hex.EncodeToString(mac) != challenge.MAC {
		t.Fatal("invalid private challenge")
	}
	now := time.Now().UnixMilli()
	return relayCheckpointWireRequest{Nonce: challenge.Nonce, relaySQLiteCheckpointRequest: expected,
		IssuedAtMS: now, ExpiresAtMS: now + 4500, MaxBrokerBytes: 1024}
}

func TestRelayCheckpointWireStagesOnlyForExactAuthenticatedChallenge(t *testing.T) {
	fixture, mailbox, broker, expected, staging := testRelayAggregateCheckpoint(t)
	client, done := openTestCheckpointWire(t, mailbox, staging, expected, func(binding relayHostBinding) error {
		if binding != expected.Binding {
			return errRelayCheckpointWireDenied
		}
		return nil
	})
	request := testCheckpointWireRequest(t, client, fixture.gate.secret, expected)
	mac, err := request.mac(fixture.gate.secret)
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(mac)
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRelayCheckpointFrame(client, body, relayCheckpointRequestLimit); err != nil {
		t.Fatal(err)
	}
	limit, _ := relayCheckpointReplyLimit(2)
	reply, err := readRelayCheckpointFrame(client, limit)
	if err != nil || len(reply) <= relayCheckpointReplyMACSize {
		t.Fatalf("invalid framed receipt: %v", err)
	}
	receipt := reply[relayCheckpointReplyMACSize:]
	proof, err := relayCheckpointReplyMAC(fixture.gate.secret, request.Nonce, request.MAC, receipt)
	if err != nil || !hmac.Equal(proof, reply[:relayCheckpointReplyMACSize]) {
		t.Fatal("private receipt does not authenticate this exchange")
	}
	var checkpoint relayAggregateCheckpoint
	if err := json.Unmarshal(receipt, &checkpoint); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := verifyAggregateRelayCheckpoint(t.Context(), staging, expected, checkpoint, fixture.gate.secret, 1024); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(broker.trace, ","); got != "freeze,current,write,verify,current,close" {
		t.Fatalf("wire incorrectly assumed broker freeze remained after staging: %s", got)
	}
}

func TestRelayCheckpointWireRejectsMalformedExpiredOrSubstitutedRequestBeforeCapture(t *testing.T) {
	for _, scenario := range []string{"nonce", "runtime", "installed", "expired", "duplicate", "over bound", "mac"} {
		t.Run(scenario, func(t *testing.T) {
			fixture, mailbox, broker, expected, staging := testRelayAggregateCheckpoint(t)
			client, done := openTestCheckpointWire(t, mailbox, staging, expected, func(relayHostBinding) error { return nil })
			request := testCheckpointWireRequest(t, client, fixture.gate.secret, expected)
			switch scenario {
			case "nonce":
				request.Nonce = strings.Repeat("6", 64)
			case "runtime":
				request.Binding.RuntimeID = strings.Repeat("7", 32)
			case "installed":
				request.StateBinding = strings.Repeat("8", 64)
			case "expired":
				request.ExpiresAtMS = request.IssuedAtMS - 1
				request.IssuedAtMS -= 4000
			case "over bound":
				request.MaxBrokerBytes++
			}
			mac, err := request.mac(fixture.gate.secret)
			if err != nil {
				t.Fatal(err)
			}
			request.MAC = hex.EncodeToString(mac)
			if scenario == "mac" {
				request.MAC = strings.Repeat("0", 64)
			}
			body, err := json.Marshal(request)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "duplicate" {
				body = append([]byte(`{"nonce":"`+request.Nonce+`",`), body[1:]...)
			}
			if err := writeRelayCheckpointFrame(client, body, relayCheckpointRequestLimit); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, errRelayCheckpointWireDenied) {
				t.Fatalf("invalid control request was not rejected: %v", err)
			}
			if len(broker.trace) != 0 {
				t.Fatalf("invalid request reached broker: %v", broker.trace)
			}
		})
	}
}

func TestRelayCheckpointWireRejectsOversizedFrameAndLostOuterPause(t *testing.T) {
	t.Run("oversized header", func(t *testing.T) {
		fixture, mailbox, broker, expected, staging := testRelayAggregateCheckpoint(t)
		client, done := openTestCheckpointWire(t, mailbox, staging, expected, func(relayHostBinding) error { return nil })
		_ = testCheckpointWireRequest(t, client, fixture.gate.secret, expected)
		if _, err := client.Write(binary.BigEndian.AppendUint32(nil, relayCheckpointRequestLimit+1)); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, errRelayCheckpointWireDenied) || len(broker.trace) != 0 {
			t.Fatalf("out-of-bounds frame reached capture: %v, %v", err, broker.trace)
		}
	})
	t.Run("pause ended before receipt", func(t *testing.T) {
		fixture, mailbox, _, expected, staging := testRelayAggregateCheckpoint(t)
		checks := 0
		client, done := openTestCheckpointWire(t, mailbox, staging, expected, func(relayHostBinding) error {
			checks++
			if checks >= 3 {
				return errRelayCheckpointWireDenied
			}
			return nil
		})
		request := testCheckpointWireRequest(t, client, fixture.gate.secret, expected)
		mac, _ := request.mac(fixture.gate.secret)
		request.MAC = hex.EncodeToString(mac)
		body, _ := json.Marshal(request)
		if err := writeRelayCheckpointFrame(client, body, relayCheckpointRequestLimit); err != nil {
			t.Fatal(err)
		}
		limit, _ := relayCheckpointReplyLimit(2)
		if _, err := readRelayCheckpointFrame(client, limit); err == nil {
			t.Fatal("Server emitted a receipt after losing outer supervisor pause")
		}
		if err := <-done; !errors.Is(err, errRelayCheckpointWireDenied) {
			t.Fatalf("lost supervisor pause was not rejected: %v", err)
		}
	})
}

func TestRelayCheckpointWireManagerPythonInterop(t *testing.T) {
	testRelayCheckpointWireManagerPythonInterop(t, false)
}

func TestRelayCheckpointWireManagerPythonRetainedInterop(t *testing.T) {
	testRelayCheckpointWireManagerPythonInterop(t, true)
}

func testRelayCheckpointWireManagerPythonInterop(t *testing.T, retained bool) {
	t.Helper()
	python := os.Getenv("PAWTALK_CHECKPOINT_TEST_PYTHON")
	if python == "" {
		t.Skip("set PAWTALK_CHECKPOINT_TEST_PYTHON to an existing Python 3.13")
	}
	fixture, mailbox, broker, expected, staging := testRelayAggregateCheckpoint(t)
	installed := []byte(`{"project":"pawtalk-012345abcdef","image":"ghcr.io/ilyarusskikh/pawtalk-server@sha256:` +
		strings.Repeat("a", 64) + `","windows":{"sha256":"` + strings.Repeat("b", 64) + `"}}`)
	state := sha256.Sum256(installed)
	expected.StateBinding = hex.EncodeToString(state[:])
	broker.request = expected
	if err := staging.WriteFile("installed-fixture.json", installed, 0600); err != nil {
		t.Fatal(err)
	}
	attachment := []byte("checkpoint wire fixture attachment bytes")
	reserved := reserveTestCheckpointAttachment(t, fixture, mailbox.attachments, attachment)
	if _, err := mailbox.attachments.upload(t.Context(), fixture.binding, fixture.senderToken, reserved.ID,
		int64(len(attachment)), attachmentTestBody(bytes.NewReader(attachment))); err != nil {
		t.Fatal(err)
	}
	if _, err := mailbox.submit(t.Context(), fixture.binding, fixture.senderToken, relayDeviceSubmission{
		RecipientID: fixture.permission.RecipientID, RecipientDeviceID: fixture.permission.RecipientDeviceID,
		EnvelopeID: strings.Repeat("b", 64), ExpiresAt: reserved.Request.ExpiresAt,
		Ciphertext: []byte("checkpoint wire fixture queued ciphertext"), AttachmentIDs: [][32]byte{reserved.ID},
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	address := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
	listener, err := net.ListenTCP("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := listener.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(expected)
	if err != nil {
		t.Fatal(err)
	}
	managerTest, err := filepath.Abs(filepath.Join("..", "manager", "tests", "manager_relay_checkpoint_wire_test.py"))
	if err != nil {
		t.Fatal(err)
	}
	mode := "--interop"
	if retained {
		mode = "--interop-retained"
		mailbox.broker = &testFinalAggregateRelayBroker{testAggregateRelayBroker: broker}
	}
	command := exec.CommandContext(ctx, python, managerTest, mode, listener.Addr().String(), string(body), staging.Name())
	var output, diagnostic bytes.Buffer
	command.Stdout, command.Stderr = &output, &diagnostic
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	connection, accepted := listener.AcceptTCP()
	if accepted != nil {
		cancel()
		_ = command.Wait()
		t.Fatalf("Python fixture did not connect: %v, %s", accepted, diagnostic.String())
	}
	policy := relayCheckpointWirePolicy{
		stateBinding: expected.StateBinding, maxBrokerBytes: 1024, maxAttachments: 2, requirePaused: func(relayHostBinding) error { return nil },
	}
	if retained {
		policy.confirmRelease = func(ctx context.Context, request relaySQLiteCheckpointRequest, requireCurrent func() error) error {
			// A private test marker represents the supervisor decision. Only the
			// test Python Manager writes it, after its real SQLite resume commit.
			wait := time.NewTicker(10 * time.Millisecond)
			defer wait.Stop()
			for {
				if err := requireCurrent(); err != nil {
					return err
				}
				value, err := staging.ReadFile("fixture-manager-invalidated")
				if err == nil {
					if string(value) != request.OperationID {
						return errRelayCheckpointWireDenied
					}
					return nil
				}
				if !errors.Is(err, os.ErrNotExist) {
					return err
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-wait.C:
				}
			}
		}
	}
	err = serveRelayCheckpointCapture(ctx, connection, mailbox, staging, policy)
	_ = connection.Close()
	if waitErr := command.Wait(); err != nil || waitErr != nil {
		t.Fatalf("Manager capture exchange failed: Server %v, Manager %v, %s", err, waitErr, diagnostic.String())
	}
	var receipt relayAggregateCheckpoint
	if err := json.Unmarshal(output.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	if err := verifyAggregateRelayCheckpoint(ctx, staging, expected, receipt, fixture.gate.secret, 1024); err != nil {
		t.Fatal(err)
	}
}

func TestRelayCheckpointWireRetainsAllWritersUntilDurableInvalidation(t *testing.T) {
	fixture, mailbox, broker, expected, staging := testRelayAggregateCheckpoint(t)
	mailbox.broker = &testFinalAggregateRelayBroker{testAggregateRelayBroker: broker}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	invalidated := make(chan struct{})
	marker := filepath.Join(t.TempDir(), "manager-invalidation")
	done := make(chan error, 1)
	go func() {
		done <- serveRelayCheckpointCapture(t.Context(), server, mailbox, staging, relayCheckpointWirePolicy{
			stateBinding: expected.StateBinding, maxBrokerBytes: 1024, maxAttachments: 2,
			requirePaused: func(binding relayHostBinding) error {
				if binding != expected.Binding {
					return errRelayCheckpointWireDenied
				}
				return nil
			},
			confirmRelease: func(ctx context.Context, request relaySQLiteCheckpointRequest, requireCurrent func() error) error {
				if request != expected || requireCurrent() != nil {
					return errRelayCheckpointWireDenied
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-invalidated:
				}
				if stored, err := os.ReadFile(marker); err != nil || string(stored) != expected.OperationID {
					return errRelayCheckpointWireDenied
				}
				return requireCurrent()
			},
		})
	}()
	request := testCheckpointWireRequest(t, client, fixture.gate.secret, expected)
	mac, err := request.mac(fixture.gate.secret)
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(mac)
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRelayCheckpointFrame(client, body, relayCheckpointRequestLimit); err != nil {
		t.Fatal(err)
	}
	limit, _ := relayCheckpointReplyLimit(2)
	if _, err := readRelayCheckpointFrame(client, limit); err != nil {
		t.Fatal(err)
	}
	fence := fixture.gate.runtime.store.relayEffectFence()
	for _, writer := range []*sync.Mutex{fence, &broker.mutation} {
		if writer.TryLock() {
			writer.Unlock()
			t.Fatal("receipt released a writer before Manager invalidation")
		}
	}
	for _, stripe := range mailbox.attachments.effects {
		select {
		case stripe <- struct{}{}:
			<-stripe
			t.Fatal("receipt released attachment work before Manager invalidation")
		default:
		}
	}
	file, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := file.WriteString(expected.OperationID)
	syncErr := file.Sync()
	if err := errors.Join(writeErr, syncErr, file.Close()); err != nil {
		t.Fatal(err)
	}
	close(invalidated)
	if err := <-done; err != nil || fixture.gate.runtime.closed || broker.trace[len(broker.trace)-1] != "close" {
		t.Fatalf("valid invalidation did not resume the writer: %v, %v", err, broker.trace)
	}
	if !fence.TryLock() {
		t.Fatal("room writer remained blocked after Manager invalidation")
	}
	fence.Unlock()
}

func TestRelayCheckpointWireRetiresWhenReceiptHandoffTimesOut(t *testing.T) {
	fixture, mailbox, broker, expected, staging := testRelayAggregateCheckpoint(t)
	mailbox.broker = &testFinalAggregateRelayBroker{testAggregateRelayBroker: broker}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	confirmed := false
	done := make(chan error, 1)
	go func() {
		done <- serveRelayCheckpointCapture(t.Context(), server, mailbox, staging, relayCheckpointWirePolicy{
			stateBinding: expected.StateBinding, maxBrokerBytes: 1024, maxAttachments: 2,
			requirePaused: func(relayHostBinding) error { return nil },
			confirmRelease: func(context.Context, relaySQLiteCheckpointRequest, func() error) error {
				confirmed = true
				return nil
			},
		})
	}()
	request := testCheckpointWireRequest(t, client, fixture.gate.secret, expected)
	request.ExpiresAtMS = request.IssuedAtMS + 2500
	mac, err := request.mac(fixture.gate.secret)
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(mac)
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRelayCheckpointFrame(client, body, relayCheckpointRequestLimit); err != nil {
		t.Fatal(err)
	}
	// Intentionally leave the receipt unread so the stream write expires.
	err = <-done
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() || confirmed || !fixture.gate.runtime.closed ||
		len(broker.trace) == 0 || broker.trace[len(broker.trace)-1] != "retire" {
		t.Fatalf("blocked receipt left an ambiguous writer active: %v, trace=%v", err, broker.trace)
	}
}
