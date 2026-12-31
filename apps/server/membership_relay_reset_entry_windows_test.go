package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsRelayResetOneShotRejectsInteractiveCaller(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		t.Skip("requires an interactive non-System token")
	}
	root := t.TempDir()
	room := filepath.Join(root, "var", "lib", "pawtalk-data", "pawtalk-012345abcdef")
	if err := runStandaloneWindowsRelayResetWorker([]string{root, room, strings.Repeat("a", 64), "1", "2", "3"}); err == nil {
		t.Fatal("interactive process reached the stopped Server reset writer")
	}
}

func TestWindowsRelayResetOneShotRejectsForeignParentAndFence(t *testing.T) {
	root := t.TempDir()
	if !windowsRelayRecoveryLocalPath(root) {
		t.Skip("requires a local fixed drive")
	}
	if relayWindowsResetManagerParent(root, windows.CurrentProcess()) {
		t.Fatal("the child process accepted itself as its Manager parent")
	}
	file := filepath.Join(root, "foreign-fence")
	if err := os.WriteFile(file, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	opened, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	if relayWindowsResetStoppedFence(root, windows.Handle(opened.Fd())) {
		t.Fatal("a foreign file satisfied the stopped Manager fence")
	}
	if _, err := relayWindowsResetInheritedHandle(strconv.FormatUint(uint64(opened.Fd()), 10)); err == nil {
		t.Fatal("a non-inherited local file was accepted as a supervisor capability")
	}
}

func TestWindowsRelayResetFenceRejectsBroadACL(t *testing.T) {
	service, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatal(err)
	}
	for _, policy := range []string{
		"O:SYD:P(A;;FA;;;SY)(A;;FR;;;BU)(A;;FR;;;WD)",
		"O:SYD:P(A;;FA;;;SY)(A;;FA;;;BU)",
	} {
		descriptor, err := windows.SecurityDescriptorFromString(policy)
		if err != nil {
			t.Fatal(err)
		}
		if relayWindowsResetFenceDACL(descriptor, service) {
			t.Fatal("broad fence permissions were accepted")
		}
	}
}

func TestWindowsRelayResetOneShotRequiresBoundDenyPolicy(t *testing.T) {
	id := func(symbol string) string { return strings.Repeat(symbol, 64) }
	config := relayResetWorkerInput{
		Binding:         relayHostBinding{Project: "pawtalk-012345abcdef", RelayID: id("a"), Generation: id("b"), RuntimeID: strings.Repeat("1", 32)},
		PreviousRelayID: id("a"), PreviousGeneration: id("c"),
		Head:  relayHostAuthorityHead{Revision: 1, Operation: id("d"), Digest: id("e")},
		Nonce: id("f"), Key: id("1"), RetirementDigest: id("2"),
	}
	encode := func() []byte {
		t.Helper()
		wire, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		return append(wire, '\n')
	}
	if _, err := relayWindowsResetRequireDenyPolicy(strings.NewReader(string(encode()))); err == nil {
		t.Fatal("old reset worker configuration silently dropped prior deny policy")
	}
	config.DenyPolicy = &relayResetWorkerDenyPolicy{Protocol: relayResetDenyPolicyProtocol,
		PreviousHead: relayHostAuthorityHead{Revision: 2, Operation: id("3"), Digest: id("4")}, PolicyDigest: id("5")}
	for _, protocol := range []int{3, 4, 5, 6} {
		config.DenyPolicy.Protocol = protocol
		original := encode()
		reader, err := relayWindowsResetRequireDenyPolicy(strings.NewReader(string(original)))
		if err != nil {
			t.Fatalf("valid protocol %d was refused: %v", protocol, err)
		}
		forwarded, err := io.ReadAll(reader)
		if err != nil || string(forwarded) != string(original) {
			t.Fatal("reset worker did not receive exact original configuration")
		}
	}
	config.DenyPolicy.Protocol = 2
	if _, err := relayWindowsResetRequireDenyPolicy(strings.NewReader(string(encode()))); err == nil {
		t.Fatal("obsolete deny policy protocol was accepted")
	}
}
