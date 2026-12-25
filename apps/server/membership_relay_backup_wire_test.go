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
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type blockedCheckpointDeadline struct {
	net.Conn
	started chan struct{}
	release chan struct{}
}

func (stream *blockedCheckpointDeadline) SetDeadline(time.Time) error {
	close(stream.started)
	<-stream.release
	return nil
}

func TestRelayCheckpointCancellationJoinsDeadlineWriterBeforeReuse(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	stream := &blockedCheckpointDeadline{started: make(chan struct{}), release: make(chan struct{})}
	released := false
	defer func() {
		if !released {
			close(stream.release)
		}
	}()
	stop := armRelayCheckpointCancelDeadline(ctx, stream)
	cancel()
	select {
	case <-stream.started:
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled checkpoint did not start its deadline write")
	}
	done := make(chan struct{})
	go func() { stop(); close(done) }()
	select {
	case <-done:
		t.Fatal("checkpoint stream can be reused before its prior deadline write finishes")
	case <-time.After(100 * time.Millisecond):
	}
	close(stream.release)
	released = true
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("checkpoint cleanup did not join the completed deadline write")
	}
}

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
	expected relaySQLiteCheckpointRequest, retained bool) relayCheckpointWireRequest {
	t.Helper()
	body, err := readRelayCheckpointFrame(client, relayCheckpointRequestLimit)
	if err != nil {
		t.Fatal(err)
	}
	var challenge relayCheckpointChallenge
	if err := json.Unmarshal(body, &challenge); err != nil {
		t.Fatal(err)
	}
	mac, err := relayCheckpointChallengeMAC(secret, expected.Binding, expected.StateBinding, challenge.Nonce, retained)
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
	request := testCheckpointWireRequest(t, client, fixture.gate.secret, expected, false)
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

func TestRelayCheckpointWireClockLeadNeverExtendsSignedInterval(t *testing.T) {
	request := relayCheckpointWireRequest{IssuedAtMS: 100, ExpiresAtMS: 140}
	for _, sample := range []struct {
		now  int64
		want time.Duration
	}{{94, 0}, {95, 40 * time.Millisecond}, {99, 40 * time.Millisecond}, {105, 35 * time.Millisecond}, {140, 0}} {
		if got := relayCheckpointRequestWindow(request, sample.now); got != sample.want {
			t.Errorf("clock sample %d yielded %v, want %v", sample.now, got, sample.want)
		}
	}
}

func TestRelayCheckpointWireRejectsMalformedExpiredOrSubstitutedRequestBeforeCapture(t *testing.T) {
	for _, scenario := range []string{"nonce", "runtime", "installed", "expired", "duplicate", "over bound", "mac"} {
		t.Run(scenario, func(t *testing.T) {
			fixture, mailbox, broker, expected, staging := testRelayAggregateCheckpoint(t)
			client, done := openTestCheckpointWire(t, mailbox, staging, expected, func(relayHostBinding) error { return nil })
			request := testCheckpointWireRequest(t, client, fixture.gate.secret, expected, false)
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
		_ = testCheckpointWireRequest(t, client, fixture.gate.secret, expected, false)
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
		request := testCheckpointWireRequest(t, client, fixture.gate.secret, expected, false)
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
	testRelayCheckpointWireManagerPythonInterop(t, false, false, false)
}

func TestRelayCheckpointWireManagerPythonRetainedInterop(t *testing.T) {
	testRelayCheckpointWireManagerPythonInterop(t, true, true, false)
}

func TestRelayCheckpointWireManagerPythonRejectsMixedModes(t *testing.T) {
	t.Run("legacy Server", func(t *testing.T) { testRelayCheckpointWireManagerPythonInterop(t, false, true, false) })
	t.Run("legacy Manager", func(t *testing.T) { testRelayCheckpointWireManagerPythonInterop(t, true, false, false) })
}

func TestRelayCheckpointWireManagerPythonTerminalInterop(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getenv("PAWTALK_CHECKPOINT_TEST_PYTHON") == "" {
		t.Skip("Linux pidfd and Python 3.13 are required")
	}
	const childFlag = "PAWTALK_CHECKPOINT_TERMINAL_CHILD"
	if os.Getenv(childFlag) == "1" {
		testRelayCheckpointWireManagerPythonInterop(t, true, true, true)
		return
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, executable, "-test.run=^TestRelayCheckpointWireManagerPythonTerminalInterop$", "-test.v")
	child.Env = append(os.Environ(), childFlag+"=1", "PAWTALK_MANAGED_STDIN=false")
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("terminal checkpoint subprocess: %v\n%s", err, output)
	}
}

func TestRelayCheckpointWireManagerPythonWindowsTerminalInterop(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("requires Windows NTFS retention")
	}
	testRelayCheckpointWireManagerPythonInterop(t, true, true, true)
}

func testRelayCheckpointWireManagerPythonInterop(t *testing.T, retained, managerRetained, terminal bool) {
	t.Helper()
	python := os.Getenv("PAWTALK_CHECKPOINT_TEST_PYTHON")
	if python == "" {
		t.Skip("set PAWTALK_CHECKPOINT_TEST_PYTHON to an existing Python 3.13")
	}
	fixture, mailbox, broker, expected, staging := testRelayAggregateCheckpoint(t)
	windowsTerminal := terminal && runtime.GOOS == "windows"
	if windowsTerminal {
		path := filepath.Join(t.TempDir(), "var", "lib", "pawtalk-manager", "relay-checkpoint-stage-"+expected.Binding.RuntimeID)
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
		var err error
		path, err = filepath.EvalSymlinks(path)
		if err != nil {
			t.Fatal(err)
		}
		staging, err = os.OpenRoot(path)
		if err != nil {
			t.Fatal(err)
		}
		defer staging.Close()
	}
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
	wireCtx := ctx
	if terminal && !windowsTerminal {
		shutdown, stop := standaloneShutdownContext()
		defer stop()
		wireCtx = shutdown
	}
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
	if managerRetained {
		mode = "--interop-retained"
	}
	if retained {
		mailbox.broker = &testFinalAggregateRelayBroker{testAggregateRelayBroker: broker}
	}
	args := []string{managerTest, mode, listener.Addr().String(), string(body), staging.Name()}
	if windowsTerminal {
		args[1] = "--interop-windows-terminal"
	} else if terminal {
		args[1] = "--interop-terminal"
		args = append(args, strconv.Itoa(os.Getpid()))
	}
	command := exec.CommandContext(ctx, python, args...)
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
		retainUntilRelease: retained, terminalOnly: windowsTerminal,
	}
	err = serveRelayCheckpointCapture(wireCtx, connection, mailbox, staging, policy)
	shutdownErr := wireCtx.Err()
	_ = connection.Close()
	waitErr := command.Wait()
	if terminal {
		if waitErr != nil || (err == nil) != windowsTerminal || (!windowsTerminal && shutdownErr != context.Canceled) || !fixture.gate.runtime.closed ||
			len(broker.trace) == 0 || broker.trace[len(broker.trace)-1] != "retire" {
			t.Fatalf("terminal exchange did not retire the writer: Server %v, Manager %v, broker %v, %s", err, waitErr, broker.trace, diagnostic.String())
		}
		if _, err := staging.Stat("checkpoint-" + expected.OperationID); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("terminal exchange left its disposable Server stage: %v", err)
		}
		return
	}
	if retained != managerRetained {
		if err == nil || waitErr == nil || !strings.Contains(diagnostic.String(), "checkpoint wire challenge") || len(broker.trace) != 0 {
			t.Fatalf("mismatched mode did not stop before capture: Server %v, Manager %v, %s", err, waitErr, diagnostic.String())
		}
		return
	}
	if err != nil || waitErr != nil {
		t.Fatalf("Manager capture exchange failed: Server %v, Manager %v, broker %v, %s", err, waitErr, broker.trace, diagnostic.String())
	}
	var receipt relayAggregateCheckpoint
	if err := json.Unmarshal(output.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	if err := verifyAggregateRelayCheckpoint(ctx, staging, expected, receipt, fixture.gate.secret, 1024); err != nil {
		t.Fatal(err)
	}
}

func TestRelayCheckpointWireRetainsAllWritersUntilAuthenticatedRelease(t *testing.T) {
	fixture, mailbox, broker, expected, staging := testRelayAggregateCheckpoint(t)
	mailbox.broker = &testFinalAggregateRelayBroker{testAggregateRelayBroker: broker}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- serveRelayCheckpointCapture(t.Context(), server, mailbox, staging, relayCheckpointWirePolicy{
			stateBinding: expected.StateBinding, maxBrokerBytes: 1024, maxAttachments: 2,
			requirePaused: func(binding relayHostBinding) error {
				if binding != expected.Binding {
					return errRelayCheckpointWireDenied
				}
				// A Host pause observation re-enters the Server. It is valid
				// before capture but cannot run while capture holds this fence.
				fence := fixture.gate.runtime.store.relayEffectFence()
				if !fence.TryLock() {
					return errRelayCheckpointWireDenied
				}
				fence.Unlock()
				return nil
			},
			retainUntilRelease: true,
		})
	}()
	request := testCheckpointWireRequest(t, client, fixture.gate.secret, expected, true)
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
		t.Fatal(err)
	}
	replyMAC := hex.EncodeToString(reply[:relayCheckpointReplyMACSize])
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
	release := testCheckpointReleaseFrame(t, fixture.gate.secret, request, replyMAC, "release")
	if err := writeRelayCheckpointFrame(client, release, relayCheckpointReleaseLimit); err != nil {
		t.Fatal(err)
	}
	ack, err := readRelayCheckpointFrame(client, relayCheckpointReleaseLimit)
	if err != nil || !bytes.Equal(ack, testCheckpointReleaseFrame(t, fixture.gate.secret, request, replyMAC, "released")) {
		t.Fatalf("missing exact released acknowledgement: %v", err)
	}
	if err := <-done; err != nil || fixture.gate.runtime.closed || broker.trace[len(broker.trace)-1] != "close" {
		t.Fatalf("valid invalidation did not resume the writer: %v, %v", err, broker.trace)
	}
	if !fence.TryLock() {
		t.Fatal("room writer remained blocked after Manager invalidation")
	}
	fence.Unlock()
}

func testCheckpointReleaseFrame(t *testing.T, secret [32]byte, request relayCheckpointWireRequest, replyMAC, phase string) []byte {
	t.Helper()
	const revision = 2
	proof, err := relayCheckpointReleaseMAC(secret, "pawtalk-relay-checkpoint-wire-"+phase+"-v1", request.Nonce, request.MAC, replyMAC, revision)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(relayCheckpointRelease{Revision: revision, MAC: hex.EncodeToString(proof)})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestRelayCheckpointWireRejectsReleaseFromAnotherExchange(t *testing.T) {
	fixture, mailbox, broker, expected, staging := testRelayAggregateCheckpoint(t)
	mailbox.broker = &testFinalAggregateRelayBroker{testAggregateRelayBroker: broker}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- serveRelayCheckpointCapture(t.Context(), server, mailbox, staging, relayCheckpointWirePolicy{
			stateBinding: expected.StateBinding, maxBrokerBytes: 1024, maxAttachments: 2,
			requirePaused: func(relayHostBinding) error { return nil }, retainUntilRelease: true,
		})
	}()
	request := testCheckpointWireRequest(t, client, fixture.gate.secret, expected, true)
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
		t.Fatalf("missing staged receipt: %v", err)
	}
	replyMAC := hex.EncodeToString(reply[:relayCheckpointReplyMACSize])
	wrong := request
	wrong.Nonce = strings.Repeat("c", 64)
	frame := testCheckpointReleaseFrame(t, fixture.gate.secret, wrong, replyMAC, "release")
	if err := writeRelayCheckpointFrame(client, frame, relayCheckpointReleaseLimit); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, errRelayCheckpointWireDenied) || !fixture.gate.runtime.closed ||
		broker.trace[len(broker.trace)-1] != "retire" {
		t.Fatalf("cross-exchange release did not retire the writer: %v, trace=%v", err, broker.trace)
	}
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
	done := make(chan error, 1)
	go func() {
		done <- serveRelayCheckpointCapture(t.Context(), server, mailbox, staging, relayCheckpointWirePolicy{
			stateBinding: expected.StateBinding, maxBrokerBytes: 1024, maxAttachments: 2,
			requirePaused:      func(relayHostBinding) error { return nil },
			retainUntilRelease: true,
		})
	}()
	request := testCheckpointWireRequest(t, client, fixture.gate.secret, expected, true)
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
	if !errors.As(err, &timeout) || !timeout.Timeout() || !fixture.gate.runtime.closed ||
		len(broker.trace) == 0 || broker.trace[len(broker.trace)-1] != "retire" {
		t.Fatalf("blocked receipt left an ambiguous writer active: %v, trace=%v", err, broker.trace)
	}
}
