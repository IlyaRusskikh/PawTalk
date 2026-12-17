//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsRelayCapacityOperatorIntentRequiresFreshExplicitAction(t *testing.T) {
	root := windowsRelayQualifiedTestDirectory(t)
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	if err := os.MkdirAll(control, 0700); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	owner := user.User.Sid
	lease := &windowsRelayHostOperationLease{file: windows.CurrentProcess(), control: control}
	activation := testWindowsRelayCapacityActivation("pawtalk-123456789abc")
	allow := func(windowsRelayCapacityFirstIntent) bool { return true }
	deny := func(windowsRelayCapacityFirstIntent) bool { return false }
	if _, err := prepareWindowsRelayCapacityOperatorIntentForOwner(lease, owner, activation, deny, allow); err == nil {
		t.Fatal("operator denial created an intent")
	}
	if _, err := prepareWindowsRelayCapacityOperatorIntentForOwner(lease, owner, activation, allow, deny); err == nil {
		t.Fatal("unverified Server created an intent")
	}
	if _, err := os.Lstat(filepath.Join(control, windowsRelayCapacityOperatorIntentFile)); !os.IsNotExist(err) {
		t.Fatal("failed authorization wrote an intent:", err)
	}
	permit, err := prepareWindowsRelayCapacityOperatorIntentForOwner(lease, owner, activation, allow, allow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openWindowsRelayCapacityHostIdentity(control, activation.Project, owner); err == nil {
		t.Fatal("operator intent alone activated Host identity")
	}
	if _, err := prepareWindowsRelayCapacityOperatorIntentForOwner(lease, owner, activation, deny, allow); err == nil {
		t.Fatal("retained intent bypassed fresh operator authorization")
	}
	if _, err := prepareWindowsRelayCapacityOperatorIntentForOwner(lease, owner, activation, allow, deny); err == nil {
		t.Fatal("retained intent bypassed fresh live Server proof")
	}
	foreign := activation
	foreign.Generation = strings.Repeat("9", 64)
	if _, err := prepareWindowsRelayCapacityOperatorIntentForOwner(lease, owner, foreign, allow, allow); err == nil {
		t.Fatal("retained intent was rebound to another generation")
	}
	if _, err := prepareWindowsRelayCapacityOperatorIntentForOwner(lease, owner, activation, allow, allow); err != nil {
		t.Fatal("same operation could not be explicitly reauthorized:", err)
	}
	if _, err := initializeWindowsRelayCapacityHostIdentity(lease, permit, owner, deny); err == nil {
		t.Fatal("operator permit bypassed first-activation recheck")
	}
	if _, err := initializeWindowsRelayCapacityHostIdentity(lease, permit, owner, allow); err == nil {
		t.Fatal("spent permit was reused after failed initializer")
	}
}

func TestWindowsRelayCapacityOperatorIntentRejectsPriorAuthorityEvidence(t *testing.T) {
	local := []string{windowsRelayCapacityFirstIntentFile, windowsRelayHostCutoverFilename,
		windowsRelayFloorLineageFilename, windowsRelayFloorKeyDirectory,
		"relay-capacity.key", "relay-capacity-policy.journal", "relay-capacity-head.journal",
		"relay-capacity-authority-anchor.journal"}
	sibling := []string{windowsRelayCapacityIdentityRoot, windowsRelayCapacitySchemaRoot,
		"pawtalk-relay-capacity-witness", "pawtalk-relay-capacity-command"}
	for _, candidate := range append(local, sibling...) {
		t.Run(candidate, func(t *testing.T) {
			root := windowsRelayQualifiedTestDirectory(t)
			control := filepath.Join(root, "var", "lib", "pawtalk-manager")
			if err := os.MkdirAll(control, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(control, candidate)
			for _, name := range sibling {
				if candidate == name {
					path = filepath.Join(filepath.Dir(control), candidate)
					break
				}
			}
			if candidate == windowsRelayFloorKeyDirectory || filepath.Dir(path) == filepath.Dir(control) {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(path, []byte("old evidence"), 0600); err != nil {
				t.Fatal(err)
			}
			user, err := windows.GetCurrentProcessToken().GetTokenUser()
			if err != nil {
				t.Fatal(err)
			}
			lease := &windowsRelayHostOperationLease{file: windows.CurrentProcess(), control: control}
			if _, err := prepareWindowsRelayCapacityOperatorIntentForOwner(lease, user.User.Sid,
				testWindowsRelayCapacityActivation("pawtalk-123456789abc"),
				func(windowsRelayCapacityFirstIntent) bool { return true },
				func(windowsRelayCapacityFirstIntent) bool { return true }); err == nil {
				t.Fatal("prior evidence admitted a fresh operator intent")
			}
			if _, err := os.Lstat(filepath.Join(control, windowsRelayCapacityOperatorIntentFile)); !os.IsNotExist(err) {
				t.Fatal("denied first intent wrote operator evidence:", err)
			}
		})
	}
}

func TestWindowsRelayCapacityOperatorIntentDoesNotRepairCorruptRequest(t *testing.T) {
	root := windowsRelayQualifiedTestDirectory(t)
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	if err := os.MkdirAll(control, 0700); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	owner := user.User.Sid
	lease := &windowsRelayHostOperationLease{file: windows.CurrentProcess(), control: control}
	activation := testWindowsRelayCapacityActivation("pawtalk-123456789abc")
	allow := func(windowsRelayCapacityFirstIntent) bool { return true }
	permit, err := prepareWindowsRelayCapacityOperatorIntentForOwner(lease, owner, activation, allow, allow)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(control, windowsRelayCapacityOperatorIntentFile)
	if err := os.WriteFile(path, []byte("{\"schemaVersion\":\"1\"}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareWindowsRelayCapacityOperatorIntentForOwner(lease, owner, activation, allow, allow); err == nil {
		t.Fatal("corrupt retained request was silently repaired")
	}
	if _, err := initializeWindowsRelayCapacityHostIdentity(lease, permit, owner, allow); err == nil {
		t.Fatal("permit survived alteration of its durable request")
	}
	if _, err := os.Lstat(filepath.Join(control, windowsRelayCapacityFirstIntentFile)); !os.IsNotExist(err) {
		t.Fatal("corrupt request consumed first-activation high-water:", err)
	}
}
