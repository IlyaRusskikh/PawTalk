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
	for _, mode := range []string{"selected", "refused", "foreign-root", "foreign-token", "service-stopped"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			operation := strings.Repeat("af", 16)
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
					exchangeWindowsRelayRecoveryOperator(serverContext, transport, root, func() bool {
						return mode != "foreign-token" && windowsRelayPipeClientIs(pipe, user.User.Sid)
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
			result := make(chan error, 1)
			go func() {
				result <- callWindowsRelayRecoveryOperator(ctx, name, process, clientRoot, operation, func(pipe windows.Handle) bool {
					var pid uint32
					return windows.GetNamedPipeServerProcessId(pipe, &pid) == nil && pid == windows.GetCurrentProcessId()
				})
			}()
			expectSelection := mode != "foreign-root" && mode != "foreign-token"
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
			if err := <-result; (err == nil) != (mode == "selected") {
				t.Fatalf("%s: %v", mode, err)
			}
			if !expectSelection && len(entered) != 0 {
				t.Fatal("unqualified request reached selection")
			}
		})
	}
}
