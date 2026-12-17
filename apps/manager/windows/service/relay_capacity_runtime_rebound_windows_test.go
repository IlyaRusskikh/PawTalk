//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func testWindowsRelayCapacityReboundSetup(t *testing.T) (string, *windows.SID,
	*windowsRelayHostOperationLease, windowsRelayCapacityFirstIntent, windowsRelayCapacityFirstIntent) {
	t.Helper()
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
	pre := testWindowsRelayCapacityActivation("pawtalk-123456789abc")
	if _, err := prepareWindowsRelayCapacityOperatorIntentForOwner(lease, owner, pre,
		testWindowsRelayCapacityServerArtifact,
		func(windowsRelayCapacityFirstIntent) bool { return true },
		func(windowsRelayCapacityFirstIntent, string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	newRuntime := pre
	newRuntime.RuntimeID = strings.Repeat("e", 64)
	return control, owner, lease, pre, newRuntime
}

func testWindowsRelayCapacityNativeEvidence(t *testing.T, control string) {
	t.Helper()
	for _, name := range []string{windowsRelayHostCutoverFilename, windowsRelayFloorLineageFilename} {
		if err := os.WriteFile(filepath.Join(control, name), []byte("native evidence fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(control, windowsRelayFloorKeyDirectory), 0700); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsRelayCapacityRuntimeReboundRequiresExactNativeContinuation(t *testing.T) {
	control, owner, lease, pre, next := testWindowsRelayCapacityReboundSetup(t)
	allow := func(windowsRelayCapacityRuntimeRebound) bool { return true }
	deny := func(windowsRelayCapacityRuntimeRebound) bool { return false }
	prepare := func(candidate windowsRelayCapacityFirstIntent, artifact string,
		operator, native func(windowsRelayCapacityRuntimeRebound) bool) (*windowsRelayCapacityReboundPermit, error) {
		return prepareWindowsRelayCapacityRuntimeReboundForOwner(lease, owner, candidate, artifact, operator, native)
	}
	if _, err := prepare(next, testWindowsRelayCapacityServerArtifact, allow, allow); err == nil {
		t.Fatal("runtime transferred before native cutover evidence")
	}
	testWindowsRelayCapacityNativeEvidence(t, control)
	for _, variant := range []struct {
		name      string
		candidate windowsRelayCapacityFirstIntent
		artifact  string
		operator  func(windowsRelayCapacityRuntimeRebound) bool
		native    func(windowsRelayCapacityRuntimeRebound) bool
	}{
		{"operator denied", next, testWindowsRelayCapacityServerArtifact, deny, allow},
		{"native F or ABSENT denied", next, testWindowsRelayCapacityServerArtifact, allow, deny},
		{"foreign artifact", next, strings.Repeat("9", 64), allow, allow},
		{"same runtime", pre, testWindowsRelayCapacityServerArtifact, allow, allow},
		{"foreign runtime scope", func() windowsRelayCapacityFirstIntent { v := next; v.Generation = strings.Repeat("9", 64); return v }(), testWindowsRelayCapacityServerArtifact, allow, allow},
		{"changed F", func() windowsRelayCapacityFirstIntent { v := next; v.FDigest = strings.Repeat("9", 64); return v }(), testWindowsRelayCapacityServerArtifact, allow, allow},
	} {
		t.Run(variant.name, func(t *testing.T) {
			if _, err := prepare(variant.candidate, variant.artifact, variant.operator, variant.native); err == nil {
				t.Fatal("foreign or unauthorised runtime transfer")
			}
			if _, err := os.Lstat(filepath.Join(control, windowsRelayCapacityRuntimeReboundFile)); !os.IsNotExist(err) {
				t.Fatal("failed transfer wrote a durable rebound:", err)
			}
		})
	}
	permit, err := prepare(next, testWindowsRelayCapacityServerArtifact, allow, allow)
	if err != nil {
		t.Fatal(err)
	}
	prior, err := readWindowsRelayCapacityOperatorIntent(control, owner)
	if err != nil {
		t.Fatal(err)
	}
	first, err := windowsRelayCapacityReadFirstIntent(control, pre.Project, owner)
	if err != nil || first.RuntimeID != next.RuntimeID || first.PreviousIntentDigest != prior.RecordDigest {
		t.Fatal("first high-water did not bind the new runtime to the old operator request:", err)
	}
	if _, err := prepare(next, testWindowsRelayCapacityServerArtifact, deny, allow); err == nil {
		t.Fatal("retained rebound bypassed fresh operator continuation")
	}
	if _, err := prepare(next, testWindowsRelayCapacityServerArtifact, allow, deny); err == nil {
		t.Fatal("retained rebound bypassed fresh pinned F+ABSENT proof")
	}
	other := next
	other.RuntimeID = strings.Repeat("f", 64)
	if _, err := prepare(other, testWindowsRelayCapacityServerArtifact, allow, allow); err == nil {
		t.Fatal("retained rebound was replaced by another runtime")
	}
	if _, err := prepare(next, testWindowsRelayCapacityServerArtifact, allow, allow); err == nil {
		t.Fatal("spent runtime transfer was replayed")
	}
	if _, err := initializeWindowsRelayCapacityHostIdentity(lease, permit, owner,
		func(windowsRelayCapacityFirstIntent) bool { return false }); err == nil {
		t.Fatal("rebound bypassed current activation predicate")
	}
	if _, err := initializeWindowsRelayCapacityHostIdentity(lease, permit, owner,
		func(windowsRelayCapacityFirstIntent) bool { return true }); err == nil {
		t.Fatal("spent rebound permit was reused")
	}
}

func TestWindowsRelayCapacityRuntimeReboundLossAndReplacementFailClosed(t *testing.T) {
	control, owner, lease, _, next := testWindowsRelayCapacityReboundSetup(t)
	testWindowsRelayCapacityNativeEvidence(t, control)
	allow := func(windowsRelayCapacityRuntimeRebound) bool { return true }
	permit, err := prepareWindowsRelayCapacityRuntimeReboundForOwner(lease, owner, next,
		testWindowsRelayCapacityServerArtifact, allow, allow)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(control, windowsRelayCapacityRuntimeReboundFile)
	if err := os.WriteFile(path, []byte(`{"schemaVersion":"1"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := initializeWindowsRelayCapacityHostIdentity(lease, permit, owner,
		func(windowsRelayCapacityFirstIntent) bool { return true }); err == nil {
		t.Fatal("altered rebound activated Host identity")
	}
	if _, err := prepareWindowsRelayCapacityRuntimeReboundForOwner(lease, owner, next,
		testWindowsRelayCapacityServerArtifact, allow, allow); err == nil {
		t.Fatal("altered rebound was automatically repaired")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := readWindowsRelayCapacityRuntimeRebound(control, owner); err == nil {
		t.Fatal("lost rebound was accepted")
	}
	if _, err := prepareWindowsRelayCapacityRuntimeReboundForOwner(lease, owner, next,
		testWindowsRelayCapacityServerArtifact, allow, allow); err == nil {
		t.Fatal("lost rebound was recreated after first-intent high-water")
	}
}

func TestWindowsRelayCapacityRuntimeReboundRequiresRetainedFirstHighWater(t *testing.T) {
	control, owner, lease, _, next := testWindowsRelayCapacityReboundSetup(t)
	testWindowsRelayCapacityNativeEvidence(t, control)
	allow := func(windowsRelayCapacityRuntimeRebound) bool { return true }
	if _, err := prepareWindowsRelayCapacityRuntimeReboundForOwner(lease, owner, next,
		testWindowsRelayCapacityServerArtifact, allow, allow); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(control, windowsRelayCapacityFirstIntentFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := readWindowsRelayCapacityRuntimeRebound(control, owner); err == nil {
		t.Fatal("rebound without first high-water was accepted")
	}
	if _, err := prepareWindowsRelayCapacityRuntimeReboundForOwner(lease, owner, next,
		testWindowsRelayCapacityServerArtifact, allow, allow); err == nil {
		t.Fatal("lost first high-water was regenerated over retained rebound")
	}
}

func TestWindowsRelayCapacityHostIdentityRejectsLostNativeCutoverEvidence(t *testing.T) {
	control, owner, _, identity, journal := testWindowsRelayCapacityFirstSchema(t)
	if err := os.Remove(filepath.Join(control, windowsRelayHostCutoverFilename)); err != nil {
		t.Fatal(err)
	}
	if _, err := openWindowsRelayCapacityHostIdentity(control, identity.record.Project, owner); err == nil {
		t.Fatal("Host identity opened after native cutover evidence disappeared")
	}
	if _, _, err := journal.read(); err == nil {
		t.Fatal("already-open schema journal ignored lost native cutover evidence")
	}
}
