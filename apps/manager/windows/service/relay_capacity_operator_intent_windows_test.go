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
	allowLive := func(windowsRelayCapacityFirstIntent, string) bool { return true }
	denyLive := func(windowsRelayCapacityFirstIntent, string) bool { return false }
	if _, err := prepareWindowsRelayCapacityOperatorIntentForOwner(lease, owner, activation, testWindowsRelayCapacityServerArtifact, deny, allowLive); err == nil {
		t.Fatal("operator denial created an intent")
	}
	if _, err := prepareWindowsRelayCapacityOperatorIntentForOwner(lease, owner, activation, testWindowsRelayCapacityServerArtifact, allow, denyLive); err == nil {
		t.Fatal("unverified Server created an intent")
	}
	if _, err := os.Lstat(filepath.Join(control, windowsRelayCapacityOperatorIntentFile)); !os.IsNotExist(err) {
		t.Fatal("failed authorization wrote an intent:", err)
	}
	var stages []uint32
	_, err = prepareWindowsRelayCapacityOperatorIntentForOwner(lease, owner, activation,
		testWindowsRelayCapacityServerArtifact, allow, allowLive, func(stage uint32) { stages = append(stages, stage) })
	if err != nil {
		t.Fatal(err)
	}
	if len(stages) != 6 || stages[0] != 25 || stages[1] != 26 || stages[2] != 27 ||
		stages[3] != 28 || stages[4] != 29 || stages[5] != 30 {
		t.Fatal("operator intent did not report durable checkpoints:", stages)
	}
	request := activation
	request.OperationID = ""
	selected, err := selectWindowsRelayCapacityOperatorActivation(control, owner, request,
		testWindowsRelayCapacityServerArtifact)
	stored, readErr := readWindowsRelayCapacityOperatorIntent(control, owner)
	if err != nil || readErr != nil || selected != stored.Activation || selected.OperationID != activation.OperationID {
		t.Fatal("an explicit retry did not reuse the exact durable intent:", err, readErr)
	}
	foreignRequest := request
	foreignRequest.Generation = strings.Repeat("9", 64)
	if _, err := selectWindowsRelayCapacityOperatorActivation(control, owner, foreignRequest,
		testWindowsRelayCapacityServerArtifact); err == nil {
		t.Fatal("foreign generation recovered a retained operator intent")
	}
	if _, err := selectWindowsRelayCapacityOperatorActivation(control, owner, request,
		strings.Repeat("9", 64)); err == nil {
		t.Fatal("foreign Server artifact recovered a retained operator intent")
	}
	if _, err := openWindowsRelayCapacityHostIdentity(control, activation.Project, owner); err == nil {
		t.Fatal("operator intent alone activated Host identity")
	}
	if _, err := prepareWindowsRelayCapacityOperatorIntentForOwner(lease, owner, activation, testWindowsRelayCapacityServerArtifact, deny, allowLive); err == nil {
		t.Fatal("retained intent bypassed fresh operator authorization")
	}
	if _, err := prepareWindowsRelayCapacityOperatorIntentForOwner(lease, owner, activation, testWindowsRelayCapacityServerArtifact, allow, denyLive); err == nil {
		t.Fatal("retained intent bypassed fresh live Server proof")
	}
	foreign := activation
	foreign.Generation = strings.Repeat("9", 64)
	if _, err := prepareWindowsRelayCapacityOperatorIntentForOwner(lease, owner, foreign, testWindowsRelayCapacityServerArtifact, allow, allowLive); err == nil {
		t.Fatal("retained intent was rebound to another generation")
	}
	if _, err := prepareWindowsRelayCapacityOperatorIntentForOwner(lease, owner, activation, testWindowsRelayCapacityServerArtifact, allow, allowLive); err != nil {
		t.Fatal("same operation could not be explicitly reauthorized:", err)
	}
	if _, err := readWindowsRelayCapacityRuntimeRebound(control, owner); err == nil {
		t.Fatal("pre-cutover request was accepted as an effective runtime")
	}
}

func TestWindowsRelayCapacityOperatorIntentRejectsPriorAuthorityEvidence(t *testing.T) {
	local := []string{windowsRelayCapacityFirstIntentFile, windowsRelayCapacityRuntimeReboundFile, windowsRelayHostCutoverFilename,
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
				testWindowsRelayCapacityServerArtifact,
				func(windowsRelayCapacityFirstIntent) bool { return true },
				func(windowsRelayCapacityFirstIntent, string) bool { return true }); err == nil {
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
	allowLive := func(windowsRelayCapacityFirstIntent, string) bool { return true }
	_, err = prepareWindowsRelayCapacityOperatorIntentForOwner(lease, owner, activation, testWindowsRelayCapacityServerArtifact, allow, allowLive)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(control, windowsRelayCapacityOperatorIntentFile)
	if err := os.WriteFile(path, []byte("{\"schemaVersion\":\"1\"}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareWindowsRelayCapacityOperatorIntentForOwner(lease, owner, activation, testWindowsRelayCapacityServerArtifact, allow, allowLive); err == nil {
		t.Fatal("corrupt retained request was silently repaired")
	}
	if _, err := readWindowsRelayCapacityRuntimeRebound(control, owner); err == nil {
		t.Fatal("corrupt request was accepted for runtime transfer")
	}
	if _, err := os.Lstat(filepath.Join(control, windowsRelayCapacityFirstIntentFile)); !os.IsNotExist(err) {
		t.Fatal("corrupt request consumed first-activation high-water:", err)
	}
}
