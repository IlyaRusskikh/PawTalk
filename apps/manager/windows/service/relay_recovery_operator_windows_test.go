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
		"capture-published", "capture-retired", "capture-refused", "capture-foreign-token"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			operation := strings.Repeat("af", 16)
			capture := strings.HasPrefix(mode, "capture-")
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
						entered <- operation
						switch mode {
						case "capture-published":
							return operation, nil
						case "capture-retired":
							return operation, errors.New("fixture failed publication")
						default:
							return "", errors.New("fixture refused retirement")
						}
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
			type response struct {
				operation string
				err       error
			}
			result := make(chan response, 1)
			go func() {
				request := operation
				if capture {
					request = ""
				}
				confirmed, err := callWindowsRelayRecoveryAction(ctx, name, process, clientRoot, request, func(pipe windows.Handle) bool {
					var pid uint32
					return windows.GetNamedPipeServerProcessId(pipe, &pid) == nil && pid == windows.GetCurrentProcessId()
				})
				result <- response{confirmed, err}
			}()
			expectSelection := mode != "foreign-root" && !strings.HasSuffix(mode, "foreign-token")
			if expectSelection {
				select {
				case checkpoint := <-entered:
					if checkpoint != operation {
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
			if (reply.err == nil) != (mode == "selected" || mode == "capture-published") {
				t.Fatalf("%s: %v", mode, reply.err)
			}
			if capture && (reply.operation == operation) != (mode == "capture-published" || mode == "capture-retired") {
				t.Fatalf("capture operation mismatch: %q, %v", reply.operation, reply.err)
			}
			if mode == "capture-retired" && !errors.Is(reply.err, errWindowsRelayCheckpointPair) {
				t.Fatalf("retirement status lost: %v", reply.err)
			}
			if !expectSelection && len(entered) != 0 {
				t.Fatal("unqualified request reached selection")
			}
		})
	}
}
