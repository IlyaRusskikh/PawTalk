package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsRelayRecoveryOperatorBindsRequestAndResult(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"selected", "refused", "foreign-root", "foreign-token", "service-stopped",
		"capture-published", "capture-retired", "capture-refused", "capture-foreign-token",
		"publish-retry", "publish-wrong-id", "publish-foreign-token", "publish-busy",
		"proposal-ready", "proposal-unavailable", "proposal-foreign-token", "proposal-with-operation",
		"reset-ready", "reset-foreign-token", "reset-bad-command",
		"progress-ready", "progress-foreign-token", "progress-with-operation",
		"operations-ready", "operations-unavailable", "operations-foreign-token", "operations-with-operation", "operations-oversize",
		"inventory-ready", "inventory-first", "inventory-foreign-token", "inventory-bad-cursor"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			operation := strings.Repeat("af", 16)
			action := windowsRelaySelectRoom
			if strings.HasPrefix(mode, "capture-") {
				action = windowsRelayCaptureRoom
			}
			if strings.HasPrefix(mode, "publish-") {
				action = windowsRelayPublishRoom
			}
			if strings.HasPrefix(mode, "proposal-") {
				action = windowsRelayReadResetProposal
			}
			if strings.HasPrefix(mode, "reset-") {
				action = windowsRelayConfirmProtectedReset
			}
			if strings.HasPrefix(mode, "progress-") {
				action = windowsRelayReadProtectedResetProgress
			}
			if strings.HasPrefix(mode, "operations-") {
				action = windowsRelayObserveOperations
			}
			if strings.HasPrefix(mode, "inventory-") {
				action = windowsRelayObserveInventory
			}
			proposal := `{"proposal":"fixture"}`
			operations := `{"sample":{"version":1,"windows":[]}}`
			inventory := `{"sample":{"version":1,"entries":[]}}`
			name := windowsRelayRecoveryPipeName(root)
			descriptor, err := windows.SecurityDescriptorFromString("O:" + user.User.Sid.String() + "D:P(A;;0x00120183;;;" + user.User.Sid.String() + ")")
			if err != nil {
				t.Fatal(err)
			}
			pipe, err := createWindowsRelayRecoveryPipe(name, descriptor)
			if err != nil {
				t.Fatal(err)
			}
			serverContext, stopServer := context.WithCancel(context.Background())
			defer stopServer()
			process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, windows.GetCurrentProcessId())
			if err != nil {
				windows.CloseHandle(pipe)
				t.Fatal(err)
			}
			defer windows.CloseHandle(process)
			transport := &windowsRelayHostPipe{pipe: pipe, process: process}
			entered := make(chan string, 1)
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer windows.CloseHandle(pipe)
				serveWindowsRelayLocalPipe(serverContext, transport, func() {
					exchangeWindowsRelayRecoveryActions(serverContext, transport, root, func() bool {
						return !strings.HasSuffix(mode, "foreign-token") && windowsRelayPipeClientIs(pipe, user.User.Sid)
					}, func(ctx context.Context, checkpoint string) error {
						if action != windowsRelaySelectRoom {
							t.Error("non-selection command reached the selection callback")
						}
						entered <- checkpoint
						if mode == "service-stopped" {
							<-ctx.Done()
							return ctx.Err()
						}
						if mode == "refused" {
							return errors.New("fixture rejected the archive")
						}
						return nil
					}, func(ctx context.Context) (string, error) {
						if action != windowsRelayCaptureRoom {
							t.Error("non-capture command reached the capture callback")
						}
						entered <- operation
						switch mode {
						case "capture-published":
							return operation, nil
						case "capture-retired":
							return operation, errors.New("fixture failed publication")
						default:
							return "", errors.New("fixture refused retirement")
						}
					}, func(ctx context.Context, checkpoint string) error {
						if action != windowsRelayPublishRoom {
							t.Error("non-publication command reached the publication callback")
						}
						entered <- checkpoint
						if checkpoint != operation {
							return errors.New("not the retired checkpoint")
						}
						return nil
					}, func(_ context.Context, observation windowsRelayObservation) []byte {
						if action != windowsRelayObserveOperations || observation != windowsRelayOperationsObservation {
							t.Error("non-operations command reached the operations callback")
						}
						entered <- "operations"
						switch mode {
						case "operations-unavailable":
							return nil
						case "operations-oversize":
							return make([]byte, windowsRelayRuntimeStatusLimit+1)
						default:
							return []byte(operations)
						}
					}, func(_ context.Context) []byte {
						if action != windowsRelayReadResetProposal {
							t.Error("non-proposal command reached the read-only callback")
						}
						entered <- "proposal"
						if mode == "proposal-unavailable" {
							return nil
						}
						return []byte(proposal)
					}, func(_ context.Context, cursor string) []byte {
						if action != windowsRelayObserveInventory {
							t.Error("non-inventory command reached the inventory callback")
						}
						entered <- cursor
						return []byte(inventory)
					}, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil,
						func(_ context.Context, command string) []byte {
							entered <- command
							return []byte(`{"status":"pending"}`)
						}, func(_ context.Context, _ string) []byte {
							entered <- "progress"
							return []byte(`{"status":"none"}`)
						})
				})
			}()
			defer func() { stopServer(); <-done }()
			clientRoot := root
			if mode == "foreign-root" {
				clientRoot += "-other"
			}
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			if mode == "publish-busy" {
				previous, err := windows.CreateFile(wide(name), windowsRelayRecoveryOperatorAccess, 0, nil, windows.OPEN_EXISTING, 0, 0)
				if err != nil {
					t.Fatal(err)
				}
				released := make(chan struct{})
				time.AfterFunc(120*time.Millisecond, func() {
					windows.CloseHandle(previous)
					close(released)
				})
				defer func() { <-released }()
			}
			type response struct {
				operation string
				err       error
			}
			result := make(chan response, 1)
			request := operation
			if action == windowsRelayCaptureRoom {
				request = ""
			}
			if action.readOnly() && !strings.HasSuffix(mode, "with-operation") {
				request = ""
			}
			if mode == "inventory-ready" || mode == "inventory-foreign-token" {
				request = strings.Repeat("x", windowsRelayInventoryCursorLimit)
			}
			if mode == "inventory-bad-cursor" {
				request = "invalid!"
			}
			if mode == "publish-wrong-id" {
				request = strings.Repeat("bf", 16)
			}
			if strings.HasPrefix(mode, "reset-") {
				request = `{"action":"confirm","proposal":"` + strings.Repeat("a", 64) + `","operation":""}`
				if mode == "reset-bad-command" {
					request = `{"action":"confirm","proposal":"wrong","operation":""}`
				}
			}
			go func() {
				confirmed, err := callWindowsRelayRecoveryAction(ctx, name, process, clientRoot, action, request, func(pipe windows.Handle) bool {
					var pid uint32
					return windows.GetNamedPipeServerProcessId(pipe, &pid) == nil && pid == windows.GetCurrentProcessId()
				})
				result <- response{confirmed, err}
			}()
			expectSelection := mode != "foreign-root" && !strings.HasSuffix(mode, "foreign-token") &&
				!strings.HasSuffix(mode, "with-operation") && mode != "inventory-bad-cursor" && mode != "reset-bad-command"
			if expectSelection {
				select {
				case checkpoint := <-entered:
					expected := operation
					if action == windowsRelayPublishRoom {
						expected = request
					}
					if action == windowsRelayReadResetProposal {
						expected = "proposal"
					}
					if action == windowsRelayObserveOperations {
						expected = "operations"
					}
					if action == windowsRelayObserveInventory {
						expected = request
					}
					if action == windowsRelayConfirmProtectedReset {
						expected = request
					}
					if action == windowsRelayReadProtectedResetProgress {
						expected = "progress"
					}
					if checkpoint != expected {
						t.Fatalf("operation mismatch: %s", checkpoint)
					}
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			if mode == "service-stopped" {
				stopServer()
			}
			reply := <-result
			published := mode == "publish-retry" || mode == "publish-busy"
			inventoryReady := mode == "inventory-first" || mode == "inventory-ready"
			if (reply.err == nil) != (mode == "selected" || mode == "capture-published" || published ||
				mode == "proposal-ready" || mode == "operations-ready" || inventoryReady ||
				mode == "reset-ready" || mode == "progress-ready") {
				t.Fatalf("%s: %v", mode, reply.err)
			}
			if (reply.operation == operation) != (mode == "capture-published" || mode == "capture-retired" || mode == "selected" || published) {
				t.Fatalf("capture operation mismatch: %q, %v", reply.operation, reply.err)
			}
			if mode == "capture-retired" && !errors.Is(reply.err, errWindowsRelayCheckpointPair) {
				t.Fatalf("retirement status lost: %v", reply.err)
			}
			if !expectSelection && len(entered) != 0 {
				t.Fatal("unqualified request reached selection")
			}
			if mode == "proposal-ready" && reply.operation != proposal {
				t.Fatalf("read-only proposal mismatch: %q", reply.operation)
			}
			if mode == "operations-ready" && reply.operation != operations {
				t.Fatalf("read-only operations mismatch: %q", reply.operation)
			}
			if inventoryReady && reply.operation != inventory {
				t.Fatalf("read-only inventory mismatch: %q", reply.operation)
			}
			if mode == "reset-ready" && reply.operation != `{"status":"pending"}` {
				t.Fatalf("reset reply mismatch: %q", reply.operation)
			}
			if mode == "progress-ready" && reply.operation != `{"status":"none"}` {
				t.Fatalf("progress reply mismatch: %q", reply.operation)
			}
		})
	}
}
