//go:build windows

package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsRelayCapacitySuccessorOperatorCommands(t *testing.T) {
	for _, testcase := range []struct {
		name, action string
		code         windowsRelayRecoveryAction
		callback     int
	}{
		{"policy", "commit-successor-policy-native", windowsRelayCommitSuccessorCapacityPolicy, 8},
		{"open", "begin-successor-open-native", windowsRelayBeginSuccessorCapacityOpen, 9},
	} {
		t.Run(testcase.name, func(t *testing.T) {
			command := windowsRelayCapacitySuccessorCommand{Action: testcase.action,
				Project: "pawtalk-123456789abc", RelayID: strings.Repeat("a", 64),
				Generation: strings.Repeat("b", 64)}
			raw, err := json.Marshal(command)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := parseWindowsRelayCapacitySuccessorCommand(string(raw), testcase.action); !ok {
				t.Fatal("canonical successor command rejected")
			}
			command.Mode = "live-authority"
			live, _ := json.Marshal(command)
			if _, ok := parseWindowsRelayCapacitySuccessorCommand(string(live), testcase.action); !ok {
				t.Fatal("canonical live authority continuation rejected")
			}
			command.Mode = ""
			for _, invalid := range []string{
				strings.Replace(string(raw), `"action":`, `"action": `, 1),
				strings.Replace(string(raw), `"project":`, `"project":"pawtalk-123456789abc","project":`, 1),
				strings.Replace(string(raw), testcase.action, "begin-first-open-native", 1),
				strings.Replace(string(live), "live-authority", "unverified", 1),
			} {
				if _, ok := parseWindowsRelayCapacitySuccessorCommand(invalid, testcase.action); ok {
					t.Fatal("malformed successor command accepted")
				}
			}
			user, err := windows.GetCurrentProcessToken().GetTokenUser()
			if err != nil {
				t.Fatal(err)
			}
			root := t.TempDir()
			name := windowsRelayRecoveryPipeName(root)
			descriptor, err := windows.SecurityDescriptorFromString("O:" + user.User.Sid.String() +
				"D:P(A;;0x00120183;;;" + user.User.Sid.String() + ")")
			if err != nil {
				t.Fatal(err)
			}
			pipe, err := createWindowsRelayRecoveryPipe(name, descriptor)
			if err != nil {
				t.Fatal(err)
			}
			process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, windows.GetCurrentProcessId())
			if err != nil {
				windows.CloseHandle(pipe)
				t.Fatal(err)
			}
			defer windows.CloseHandle(process)
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			transport := &windowsRelayHostPipe{pipe: pipe, process: process}
			called := make(chan string, 1)
			controls := make([]func(context.Context, string) []byte, 10)
			controls[testcase.callback] = func(_ context.Context, received string) []byte {
				called <- received
				return []byte(`{"phase":"RELAY_CLOSED"}`)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer windows.CloseHandle(pipe)
				serveWindowsRelayLocalPipe(ctx, transport, func() {
					exchangeWindowsRelayRecoveryActions(ctx, transport, root,
						func() bool { return windowsRelayPipeClientIs(pipe, user.User.Sid) },
						nil, nil, nil, nil, nil, nil, controls...)
				})
			}()
			defer func() { cancel(); <-done }()
			reply, err := callWindowsRelayRecoveryAction(ctx, name, process, root,
				testcase.code, string(raw), func(pipe windows.Handle) bool {
					var pid uint32
					return windows.GetNamedPipeServerProcessId(pipe, &pid) == nil && pid == windows.GetCurrentProcessId()
				})
			if err != nil || reply != `{"phase":"RELAY_CLOSED"}` {
				t.Fatalf("successor operator pipe: %s %v", reply, err)
			}
			select {
			case received := <-called:
				if received != string(raw) {
					t.Fatal("operator command changed on the pipe")
				}
			default:
				t.Fatal("successor command did not reach its callback")
			}
		})
	}
}
