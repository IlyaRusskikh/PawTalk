package main

import (
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWindowsRelayCheckpointAdapterPinsStageAndWaitsForTrigger(t *testing.T) {
	testWindowsRelayCheckpointAdapter(t, "challenge")
}

func TestWindowsRelayCheckpointAdapterReusesManagedStream(t *testing.T) {
	testWindowsRelayCheckpointAdapter(t, "reuse")
}

func TestWindowsRelayCheckpointAdapterTransfersAuthenticatedSnapshot(t *testing.T) {
	for _, mode := range []string{"cancelled", "retired", "broker failure", "unexpected command"} {
		t.Run(mode, func(t *testing.T) { testWindowsRelayCheckpointAdapter(t, mode) })
	}
}

func testWindowsRelayCheckpointAdapter(t *testing.T, mode string) {
	t.Helper()
	transfer := mode != "challenge" && mode != "reuse"
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	owner := user.User.Sid
	if owner.IsWellKnown(windows.WinLocalSystemSid) {
		t.Skip("same-user fixture requires a non-SYSTEM owner")
	}
	fixture, mailbox, broker, expected, _ := testRelayAggregateCheckpoint(t)
	mailbox.broker = &testFinalAggregateRelayBroker{testAggregateRelayBroker: broker, failRetire: mode == "broker failure"}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	if err := os.MkdirAll(control, 0700); err != nil {
		t.Fatal(err)
	}
	stagePath := filepath.Join(control, "relay-checkpoint-stage-"+expected.Binding.RuntimeID)
	descriptor, err := windows.SecurityDescriptorFromString("O:" + owner.String() + "D:P(A;OICI;FA;;;" + owner.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	name, err := windows.UTF16PtrFromString(stagePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.CreateDirectory(name, &attributes); err != nil {
		t.Fatal(err)
	}
	stage, err := openWindowsRelayPinnedObject(stagePath, true)
	if err != nil {
		t.Fatal(err)
	}
	defer stage.Close()
	manager, child := windowsCheckpointBootstrapFixturePipe(t, owner, "", windows.PIPE_TYPE_BYTE, windows.FILE_FLAG_OVERLAPPED)
	defer func() {
		if child != 0 {
			_ = windows.CloseHandle(child)
		}
	}()
	stream := os.NewFile(uintptr(manager), "fixture Manager checkpoint pipe")
	defer stream.Close()
	if err := windows.ConnectNamedPipe(manager, &windows.Overlapped{}); !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		t.Fatalf("fixture pipe did not connect: %v", err)
	}
	otherRuntime := strings.Repeat("a", 32)
	if otherRuntime == expected.Binding.RuntimeID {
		otherRuntime = strings.Repeat("b", 32)
	}
	if err := os.Mkdir(filepath.Join(control, "relay-checkpoint-stage-"+otherRuntime), 0700); err != nil {
		t.Fatal(err)
	}
	if checkpoint, err := openWindowsRelayCheckpoint(root, otherRuntime, child, windows.Handle(stage.Fd()), owner); !errors.Is(err, errRelayCheckpointWireDenied) {
		if checkpoint != nil {
			checkpoint.close()
		}
		t.Fatalf("different pinned stage accepted: %v", err)
	}
	checkpoint, err := openWindowsRelayCheckpoint(root, expected.Binding.RuntimeID, child, windows.Handle(stage.Fd()), owner)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint.reusable = mode == "reuse"
	_ = windows.CloseHandle(child)
	child = 0
	policy := relayCheckpointWirePolicy{
		stateBinding: expected.StateBinding, maxBrokerBytes: 1024, maxAttachments: 2, retainUntilRelease: true,
		requirePaused: func(binding relayHostBinding) error {
			if binding != expected.Binding {
				return errRelayCheckpointWireDenied
			}
			return nil
		},
	}
	stop := checkpoint.start(t.Context(), mailbox, policy)
	defer stop()
	if err := stream.SetReadDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var unexpected [1]byte
	if n, err := stream.Read(unexpected[:]); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("unexpected data before trigger: %d, %v", n, err)
	}
	if err := stream.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	body, err := readRelayCheckpointFrame(stream, relayCheckpointRequestLimit)
	if err != nil {
		t.Fatal(err)
	}
	var challenge relayCheckpointChallenge
	if err := json.Unmarshal(body, &challenge); err != nil {
		t.Fatal(err)
	}
	proof, err := relayCheckpointChallengeMAC(fixture.gate.secret, expected.Binding, expected.StateBinding, challenge.Nonce, true)
	if err != nil || challenge.MAC != hex.EncodeToString(proof) {
		t.Fatalf("wrong retained challenge: %v", err)
	}
	if transfer {
		now := time.Now().UnixMilli()
		request := relayCheckpointWireRequest{Nonce: challenge.Nonce, relaySQLiteCheckpointRequest: expected,
			IssuedAtMS: now, ExpiresAtMS: now + 4500, MaxBrokerBytes: 1024}
		mac, err := request.mac(fixture.gate.secret)
		if err != nil {
			t.Fatal(err)
		}
		request.MAC = hex.EncodeToString(mac)
		encoded, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeRelayCheckpointFrame(stream, encoded, relayCheckpointRequestLimit); err != nil {
			t.Fatal(err)
		}
		limit, _ := relayCheckpointReplyLimit(2)
		reply, err := readRelayCheckpointFrame(stream, limit)
		if err != nil || len(reply) <= relayCheckpointReplyMACSize {
			t.Fatalf("checkpoint reply missing: %v", err)
		}
		body := reply[relayCheckpointReplyMACSize:]
		mac, err = relayCheckpointReplyMAC(fixture.gate.secret, request.Nonce, request.MAC, body)
		if err != nil || !hmac.Equal(mac, reply[:relayCheckpointReplyMACSize]) {
			t.Fatal("checkpoint receipt does not match the exchange")
		}
		var receipt relayAggregateCheckpoint
		if err := json.Unmarshal(body, &receipt); err != nil {
			t.Fatal(err)
		}
		staged, err := os.OpenRoot(stagePath)
		if err != nil {
			t.Fatal(err)
		}
		defer staged.Close()
		if err := verifyAggregateRelayCheckpoint(t.Context(), staged, expected, receipt, fixture.gate.secret, 1024); err != nil {
			t.Fatal(err)
		}
		if mode != "cancelled" {
			command := relayCheckpointTerminalRequest
			if mode == "unexpected command" {
				command = 0
			}
			if _, err := stream.Write([]byte{command}); err != nil {
				t.Fatal(err)
			}
			var witness [1]byte
			_, err := io.ReadFull(stream, witness[:])
			if mode == "retired" {
				if err != nil || witness[0] != relayCheckpointTerminalAck {
					t.Fatalf("broker did not confirm terminal retirement: %x, %v", witness, err)
				}
			} else if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("failed retirement supplied a witness or left the pipe open: %x, %v", witness, err)
			}
		}
	}
	stop()
	if mode == "reuse" {
		for attempt := 0; attempt < 3; attempt++ {
			if err := checkpoint.stream.SetDeadline(time.Time{}); err != nil {
				t.Fatalf("reset managed checkpoint deadline: %v", err)
			}
			stopAgain := checkpoint.start(t.Context(), mailbox, policy)
			if err := stream.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := stream.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			if _, err := readRelayCheckpointFrame(stream, relayCheckpointRequestLimit); err != nil {
				t.Fatalf("reused managed checkpoint did not challenge: %v", err)
			}
			stopAgain()
		}
		checkpoint.close()
	}
	if _, err := readRelayCheckpointFrame(stream, relayCheckpointRequestLimit); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("checkpoint endpoint remained open after cancellation: %v", err)
	}
	if transfer {
		if len(broker.trace) == 0 || broker.trace[len(broker.trace)-1] != "retire" {
			t.Fatalf("unreleased test broker was not retired: %v", broker.trace)
		}
	} else if len(broker.trace) != 0 {
		t.Fatal("capture ran without an authenticated request")
	}
}
