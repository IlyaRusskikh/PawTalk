//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func fixtureWindowsRelayUnprovisionedHostKey(t *testing.T) (*windowsRelayFloorDirectory, *windows.SID, []byte) {
	t.Helper()
	root := windowsRelayQualifiedTestDirectory(t)
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	if err := os.MkdirAll(control, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := openWindowsRelayFloorDirectory(control, testWindowsRelayFloorOwner)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dir.close)
	owner, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	raw := testWindowsFloorRaw()
	if err := dir.writeCAS([32]byte{}, raw); err != nil {
		t.Fatal(err)
	}
	return dir, owner.User.Sid, raw
}

func fixtureWindowsRelayCutoverIntent(t *testing.T, dir *windowsRelayFloorDirectory, owner *windows.SID, raw []byte) {
	t.Helper()
	if err := dir.prepareHostCutoverIntentForOwner(owner, testWindowsFloorOperation,
		func(observed []byte) bool { return bytes.Equal(observed, raw) }); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsRelayHostCutoverIntentRequiresCurrentProofAndPreservesFence(t *testing.T) {
	dir, owner, raw := fixtureWindowsRelayUnprovisionedHostKey(t)
	marker := filepath.Join(dir.path, windowsRelayHostCutoverFilename)
	if err := dir.prepareHostCutoverIntentForOwner(owner, testWindowsFloorOperation,
		func([]byte) bool { return false }); err == nil {
		t.Fatal("created a cutover fence without current Host proof")
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatalf("denied cutover created a marker: %v", err)
	}
	fixtureWindowsRelayCutoverIntent(t, dir, owner, raw)
	original, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	fixtureWindowsRelayCutoverIntent(t, dir, owner, raw)
	if err := dir.prepareHostCutoverIntentForOwner(owner, strings.Repeat("e", 32),
		func(observed []byte) bool { return bytes.Equal(observed, raw) }); err == nil {
		t.Fatal("reused a cutover fence for a different operation")
	}
	after, err := os.ReadFile(marker)
	if err != nil || !bytes.Equal(after, original) {
		t.Fatalf("cutover retry changed the durable marker: %v", err)
	}
	if err := os.WriteFile(marker, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := dir.prepareHostCutoverIntentForOwner(owner, testWindowsFloorOperation,
		func(observed []byte) bool { return bytes.Equal(observed, raw) }); err == nil {
		t.Fatal("replaced a partial cutover marker")
	}
	if after, err := os.ReadFile(marker); err != nil || !bytes.Equal(after, []byte("partial")) {
		t.Fatalf("partial marker was replaced: %v", err)
	}
}

func TestWindowsRelayHostKeyProvisionRequiresVerifiedLiveFloor(t *testing.T) {
	dir, owner, raw := fixtureWindowsRelayUnprovisionedHostKey(t)
	keyDirectory := filepath.Join(dir.path, windowsRelayFloorKeyDirectory)
	if err := dir.provisionHostKeyForOwner(owner, testWindowsFloorOperation, func([]byte) bool { return false }); err == nil {
		t.Fatal("created a Host key without a verified live floor")
	}
	if _, err := os.Lstat(keyDirectory); !os.IsNotExist(err) {
		t.Fatalf("denied first activation changed Host storage: %v", err)
	}
	if err := dir.provisionHostKeyForOwner(owner, testWindowsFloorOperation,
		func(observed []byte) bool { return bytes.Equal(observed, raw) }); err == nil {
		t.Fatal("created a Host key without a cutover intent")
	}
	fixtureWindowsRelayCutoverIntent(t, dir, owner, raw)
	var stage uint32
	if err := dir.provisionHostKeyForOwnerWithStage(owner, testWindowsFloorOperation,
		func(observed []byte) bool { return bytes.Equal(observed, raw) },
		func(value uint32) { stage = value }); err != nil {
		t.Fatalf("verified Host key provision failed: %v", err)
	}
	if stage != 38 {
		t.Fatalf("verified Host key provision stopped at stage %d", stage)
	}
	key, err := readWindowsRelayFloorHostKeyForOwner(dir, owner)
	if err != nil || key == [32]byte{} {
		t.Fatalf("provisioned Host key was not readable: %v", err)
	}
	snapshot, err := dir.readVerifiedSnapshot(key)
	clear(key[:])
	if err != nil || snapshot.state != windowsRelayFloorClean || !bytes.Equal(snapshot.raw, raw) {
		t.Fatalf("first Host lineage did not bind the exact F: %v", err)
	}
	if err := dir.provisionHostKeyForOwner(owner, testWindowsFloorOperation,
		func(observed []byte) bool { return bytes.Equal(observed, raw) }); err == nil {
		t.Fatal("reprovisioned an existing Host key")
	}
}

func TestWindowsRelayHostKeyProvisionRejectsPartialDirectory(t *testing.T) {
	dir, owner, raw := fixtureWindowsRelayUnprovisionedHostKey(t)
	fixtureWindowsRelayCutoverIntent(t, dir, owner, raw)
	keyDirectory := filepath.Join(dir.path, windowsRelayFloorKeyDirectory)
	if err := os.Mkdir(keyDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := dir.provisionHostKeyForOwner(owner, testWindowsFloorOperation,
		func(observed []byte) bool { return bytes.Equal(observed, raw) }); err == nil {
		t.Fatal("reused a partial Host key directory")
	}
	if _, err := os.Lstat(filepath.Join(keyDirectory, windowsRelayFloorKeyFilename)); !os.IsNotExist(err) {
		t.Fatalf("partial activation generated a replacement key: %v", err)
	}
}

func TestWindowsRelayHostKeyProvisionRejectsForeignIntent(t *testing.T) {
	for name, mutate := range map[string]func(*windowsRelayHostCutoverIntent){
		"wrong operation": func(intent *windowsRelayHostCutoverIntent) { intent.Operation = strings.Repeat("e", 32) },
		"wrong floor":     func(intent *windowsRelayHostCutoverIntent) { intent.Floor = strings.Repeat("f", 64) },
		"active phase":    func(intent *windowsRelayHostCutoverIntent) { intent.Phase = "ACTIVE" },
	} {
		t.Run(name, func(t *testing.T) {
			dir, owner, raw := fixtureWindowsRelayUnprovisionedHostKey(t)
			fixtureWindowsRelayCutoverIntent(t, dir, owner, raw)
			intent := windowsRelayHostCutoverIntent{Schema: 1, Phase: "PREPARED",
				Operation: testWindowsFloorOperation, Floor: windowsRelayFloorDigest(raw)}
			mutate(&intent)
			wire, err := json.Marshal(intent)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir.path, windowsRelayHostCutoverFilename), wire, 0600); err != nil {
				t.Fatal(err)
			}
			if err := dir.provisionHostKeyForOwner(owner, testWindowsFloorOperation,
				func(observed []byte) bool { return bytes.Equal(observed, raw) }); err == nil {
				t.Fatal("foreign cutover intent created a Host key")
			}
			if _, err := os.Lstat(filepath.Join(dir.path, windowsRelayFloorKeyDirectory)); !os.IsNotExist(err) {
				t.Fatalf("foreign intent changed Host storage: %v", err)
			}
		})
	}
}

func TestWindowsRelayHostKeyProvisionResumesOnlyTheSameVerifiedOperation(t *testing.T) {
	dir, owner, raw := fixtureWindowsRelayUnprovisionedHostKey(t)
	fixtureWindowsRelayCutoverIntent(t, dir, owner, raw)
	live := func(observed []byte) bool { return bytes.Equal(observed, raw) }
	if err := dir.provisionHostKeyForOwner(owner, testWindowsFloorOperation, live); err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := dir.completeHostKeyProvisionForOwner(owner, testWindowsFloorOperation, live); err != nil {
			t.Fatalf("same-operation completion %d failed: %v", attempt, err)
		}
	}
	if err := dir.completeHostKeyProvisionForOwner(owner, strings.Repeat("e", 32), live); err == nil {
		t.Fatal("resumed a different Host cutover operation")
	}
	if err := dir.completeHostKeyProvisionForOwner(owner, testWindowsFloorOperation,
		func([]byte) bool { return false }); err == nil {
		t.Fatal("completed a Host cutover without current live proof")
	}
	keyPath := filepath.Join(dir.path, windowsRelayFloorKeyDirectory, windowsRelayFloorKeyFilename)
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := dir.completeHostKeyProvisionForOwner(owner, testWindowsFloorOperation, live); err == nil {
		t.Fatal("recovered a lost Host key by creating a replacement")
	}
}

func TestWindowsRelayHostKeyProvisionClosesOnChangedCutoverIntent(t *testing.T) {
	dir, owner, raw := fixtureWindowsRelayUnprovisionedHostKey(t)
	fixtureWindowsRelayCutoverIntent(t, dir, owner, raw)
	marker := filepath.Join(dir.path, windowsRelayHostCutoverFilename)
	original, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	live := func(observed []byte) bool {
		calls++
		if calls == 2 {
			foreign := windowsRelayHostCutoverIntent{Schema: 1, Phase: "PREPARED",
				Operation: testWindowsFloorOperation, Floor: strings.Repeat("f", 64)}
			wire, _ := json.Marshal(foreign)
			if err := os.WriteFile(marker, wire, 0600); err != nil {
				t.Fatal(err)
			}
		}
		return bytes.Equal(observed, raw)
	}
	if err := dir.provisionHostKeyForOwner(owner, testWindowsFloorOperation, live); err == nil {
		t.Fatal("accepted a changed cutover intent after key creation")
	}
	if records, err := dir.readLineage(); err != nil || records != nil {
		t.Fatalf("changed intent published a Host lineage: %v", err)
	}
	if err := dir.completeHostKeyProvisionForOwner(owner, testWindowsFloorOperation,
		func(observed []byte) bool { return bytes.Equal(observed, raw) }); err == nil {
		t.Fatal("completed a cutover with a foreign intent")
	}
	if err := os.WriteFile(marker, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := dir.completeHostKeyProvisionForOwner(owner, testWindowsFloorOperation,
		func(observed []byte) bool { return bytes.Equal(observed, raw) }); err != nil {
		t.Fatalf("same-operation recovery with the restored intent failed: %v", err)
	}
}
