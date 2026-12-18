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

func TestWindowsRelayCapacitySelectCommandRejectsNoncanonicalAndDuplicate(t *testing.T) {
	command := windowsRelayCapacitySelectCommand{Action: "select-capacity-plan-native",
		Project: "pawtalk-123456789abc", Plan: json.RawMessage(`{"schemaVersion":"2"}`)}
	raw, err := json.Marshal(command)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parseWindowsRelayCapacitySelectCommand(string(raw)); !ok {
		t.Fatal("canonical selection command rejected")
	}
	for _, candidate := range []string{
		string(raw[:len(raw)-1]) + `,"other":"x"}`,
		strings.Replace(string(raw), `"project":`, `"project":"pawtalk-123456789abc","project":`, 1),
		strings.Replace(string(raw), `"action":`, `"action": `, 1),
	} {
		if _, ok := parseWindowsRelayCapacitySelectCommand(candidate); ok {
			t.Fatalf("unqualified command accepted: %s", candidate)
		}
	}
}

func TestWindowsRelayCapacitySelectCommandUsesBoundedOperatorPipe(t *testing.T) {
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
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer windows.CloseHandle(pipe)
		serveWindowsRelayLocalPipe(ctx, transport, func() {
			exchangeWindowsRelayRecoveryActions(ctx, transport, root,
				func() bool { return windowsRelayPipeClientIs(pipe, user.User.Sid) },
				nil, nil, nil, nil, nil, nil,
				nil, nil, nil, nil, nil,
				func(_ context.Context, command string) []byte {
					called <- command
					return []byte(`{"phase":"PLAN_STAGED_RELAY_CLOSED"}`)
				})
		})
	}()
	defer func() { cancel(); <-done }()
	command := windowsRelayCapacitySelectCommand{Action: "select-capacity-plan-native",
		Project: "pawtalk-123456789abc",
		Plan:    json.RawMessage(`{"padding":"` + strings.Repeat("x", 900) + `"}`)}
	encoded, _ := json.Marshal(command)
	if len(encoded) <= windowsRelayOperatorCommandLimit {
		t.Fatal("fixture did not exercise the expanded plan frame")
	}
	reply, err := callWindowsRelayRecoveryAction(ctx, name, process, root,
		windowsRelaySelectCapacityPlan, string(encoded), func(pipe windows.Handle) bool {
			var pid uint32
			return windows.GetNamedPipeServerProcessId(pipe, &pid) == nil && pid == windows.GetCurrentProcessId()
		})
	if err != nil || reply != `{"phase":"PLAN_STAGED_RELAY_CLOSED"}` {
		t.Fatalf("selection transport failed: %s %v", reply, err)
	}
	select {
	case received := <-called:
		if received != string(encoded) {
			t.Fatal("selection command changed in transport")
		}
	default:
		t.Fatal("selection command did not reach the operator callback")
	}
}
