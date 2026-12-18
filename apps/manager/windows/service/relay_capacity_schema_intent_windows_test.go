//go:build windows

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func testWindowsRelayCapacityActivation(project string) windowsRelayCapacityFirstIntent {
	return windowsRelayCapacityFirstIntent{Project: project, RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), OperationID: strings.Repeat("c", 64),
		RuntimeID: strings.Repeat("d", 64), FRevision: "1", FOperation: strings.Repeat("f", 64),
		FDigest: strings.Repeat("0", 64)}
}

const testWindowsRelayCapacityServerArtifact = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func testWindowsRelayCapacityReboundPermit(t *testing.T, lease *windowsRelayHostOperationLease,
	owner *windows.SID, activation windowsRelayCapacityFirstIntent) *windowsRelayCapacityReboundPermit {
	t.Helper()
	_, err := prepareWindowsRelayCapacityOperatorIntentForOwner(lease, owner, activation,
		testWindowsRelayCapacityServerArtifact,
		func(windowsRelayCapacityFirstIntent) bool { return true },
		func(windowsRelayCapacityFirstIntent, string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{windowsRelayHostCutoverFilename, windowsRelayFloorLineageFilename} {
		if err := os.WriteFile(filepath.Join(lease.control, name), []byte("native evidence fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(lease.control, windowsRelayFloorKeyDirectory), 0700); err != nil {
		t.Fatal(err)
	}
	activation.RuntimeID = strings.Repeat("e", 64)
	permit, err := prepareWindowsRelayCapacityRuntimeReboundForOwner(lease, owner, activation,
		testWindowsRelayCapacityServerArtifact,
		func(windowsRelayCapacityRuntimeRebound) bool { return true },
		func(windowsRelayCapacityRuntimeRebound) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	return permit
}

func testWindowsRelayCapacityFirstSchema(t *testing.T) (string, *windows.SID,
	*windowsRelayHostOperationLease, *windowsRelayCapacityHostIdentity, *windowsRelayCapacitySchemaJournal) {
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
	project := "pawtalk-123456789abc"
	activation := testWindowsRelayCapacityActivation(project)
	if _, err := openWindowsRelayCapacityHostIdentity(control, project, owner); err == nil {
		t.Fatal("ordinary open initialized absent Host identity")
	}
	permit := testWindowsRelayCapacityReboundPermit(t, lease, owner, activation)
	identity, err := initializeWindowsRelayCapacityHostIdentity(lease, permit, owner,
		func(windowsRelayCapacityFirstIntent) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := initializeWindowsRelayCapacityHostIdentity(lease, permit, owner,
		func(windowsRelayCapacityFirstIntent) bool { return true }); err == nil {
		t.Fatal("first identity reinitialized")
	}
	journal, err := openWindowsRelayCapacitySchemaJournal(identity, owner)
	if err != nil {
		t.Fatal(err)
	}
	return control, owner, lease, identity, journal
}

func TestWindowsRelayCapacityFirstSchemaIntentIsOneUse(t *testing.T) {
	control, owner, lease, identity, journal := testWindowsRelayCapacityFirstSchema(t)
	record := windowsRelayCapacitySchemaRecord{RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), Operation: strings.Repeat("c", 64),
		Runtime: strings.Repeat("e", 64), Session: strings.Repeat("d", 64),
		FRevision: "1", FOperation: strings.Repeat("f", 64), FDigest: strings.Repeat("0", 64)}
	invalid := record
	invalid.FRevision = "0"
	if err := journal.prepare(lease, invalid, func(windowsRelayCapacitySchemaRecord) bool { return true },
		func(windowsRelayCapacitySchemaRecord) bool { return true }); err == nil {
		t.Fatal("invalid first schema intent accepted")
	}
	foreign := record
	foreign.Generation = strings.Repeat("9", 64)
	if err := journal.prepare(lease, foreign, func(windowsRelayCapacitySchemaRecord) bool { return true },
		func(windowsRelayCapacitySchemaRecord) bool { return true }); err == nil {
		t.Fatal("foreign generation consumed first schema intent")
	}
	if err := journal.prepare(lease, record, func(windowsRelayCapacitySchemaRecord) bool { return false },
		func(windowsRelayCapacitySchemaRecord) bool { return true }); err == nil {
		t.Fatal("unverified F prepared schema")
	}
	if phase, _, err := journal.read(); err != nil || phase != "VIRGIN" {
		t.Fatalf("failed proof changed first intent: %q, %v", phase, err)
	}
	if err := journal.prepare(lease, record, func(windowsRelayCapacitySchemaRecord) bool { return true },
		func(windowsRelayCapacitySchemaRecord) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if err := journal.prepare(lease, record, func(windowsRelayCapacitySchemaRecord) bool { return true },
		func(windowsRelayCapacitySchemaRecord) bool { return true }); err == nil {
		t.Fatal("prepared schema intent reused")
	}
	reopened, err := openWindowsRelayCapacitySchemaJournal(identity, owner)
	if err != nil {
		t.Fatal(err)
	}
	phase, prepared, err := reopened.read()
	if err != nil || phase != "SCHEMA_PREPARED" || prepared == nil {
		t.Fatalf("prepared intent was lost: %q, %v", phase, err)
	}
	if err := reopened.confirm(lease, *prepared, func(windowsRelayCapacitySchemaRecord) bool { return true },
		func(windowsRelayCapacitySchemaRecord) bool { return false }); err == nil {
		t.Fatal("nonempty Server schema was confirmed")
	}
	if err := reopened.confirm(lease, *prepared, func(windowsRelayCapacitySchemaRecord) bool { return true },
		func(windowsRelayCapacitySchemaRecord) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if phase, _, err := reopened.read(); err != nil || phase != "SCHEMA_CONFIRMED" {
		t.Fatalf("confirmed intent unavailable: %q, %v", phase, err)
	}
	if err := os.Remove(filepath.Join(reopened.root, windowsRelayCapacitySchemaPrepared)); err != nil {
		t.Fatal(err)
	}
	if _, err := openWindowsRelayCapacitySchemaJournal(identity, owner); err == nil {
		t.Fatal("lost prepared witness accepted after confirmation")
	}
	if _, err := openWindowsRelayCapacityHostIdentity(control, identity.record.Project, owner); err != nil {
		t.Fatal("schema quarantine unnecessarily erased independent Host identity:", err)
	}
}

func TestWindowsRelayCapacityLostVirginIsNotFresh(t *testing.T) {
	_, owner, _, identity, journal := testWindowsRelayCapacityFirstSchema(t)
	if err := os.Remove(filepath.Join(journal.root, windowsRelayCapacitySchemaVirgin)); err != nil {
		t.Fatal(err)
	}
	if _, err := openWindowsRelayCapacitySchemaJournal(identity, owner); err == nil {
		t.Fatal("lost virgin witness permitted first schema")
	}
}

func TestWindowsRelayCapacityLostSchemaKeyIsNotRecreated(t *testing.T) {
	_, owner, _, identity, journal := testWindowsRelayCapacityFirstSchema(t)
	if err := os.Remove(filepath.Join(journal.root, windowsRelayCapacitySchemaKey)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := journal.read(); err == nil {
		t.Fatal("already-open journal retained a deleted key")
	}
	if _, err := openWindowsRelayCapacitySchemaJournal(identity, owner); err == nil {
		t.Fatal("lost protected schema key was recreated")
	}
	if _, err := prepareWindowsRelayCapacityOperatorIntentForOwner(&windowsRelayHostOperationLease{
		file: windows.CurrentProcess(), control: identity.control}, owner,
		testWindowsRelayCapacityActivation(identity.record.Project),
		testWindowsRelayCapacityServerArtifact,
		func(windowsRelayCapacityFirstIntent) bool { return true },
		func(windowsRelayCapacityFirstIntent, string) bool { return true }); err == nil {
		t.Fatal("a new operator permit replaced lost schema key")
	}
}

func TestWindowsRelayCapacityFirstIntentSurvivesBothRootLosses(t *testing.T) {
	control, owner, lease, identity, journal := testWindowsRelayCapacityFirstSchema(t)
	if _, err := windowsRelayCapacityReadFirstIntent(control, identity.record.Project, owner); err != nil {
		t.Fatal("first Host high-water is missing:", err)
	}
	for _, path := range []string{
		filepath.Join(journal.root, windowsRelayCapacitySchemaVirgin),
		filepath.Join(journal.root, windowsRelayCapacityCommandVirgin),
		filepath.Join(journal.root, windowsRelayCapacitySchemaKey),
		journal.root,
		filepath.Join(identity.root, windowsRelayCapacityIdentityFile),
		identity.root,
	} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := prepareWindowsRelayCapacityOperatorIntentForOwner(lease, owner,
		testWindowsRelayCapacityActivation(identity.record.Project),
		testWindowsRelayCapacityServerArtifact,
		func(windowsRelayCapacityFirstIntent) bool { return true },
		func(windowsRelayCapacityFirstIntent, string) bool { return true }); err == nil {
		t.Fatal("lost Host identity and schema roots were treated as first activation")
	}
	if _, err := openWindowsRelayCapacityHostIdentity(control, identity.record.Project, owner); err == nil {
		t.Fatal("first intent alone was treated as a completed Host identity")
	}
}

func TestWindowsRelayCapacityAlreadyOpenJournalRejectsReplacement(t *testing.T) {
	_, owner, _, identity, journal := testWindowsRelayCapacityFirstSchema(t)
	keyPath := filepath.Join(journal.root, windowsRelayCapacitySchemaKey)
	if err := os.WriteFile(keyPath, []byte(strings.Repeat("q", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := journal.read(); err == nil {
		t.Fatal("already-open journal retained a replaced schema key")
	}
	// Restore only to exercise identity replacement independently.
	if err := os.WriteFile(keyPath, journal.key[:], 0600); err != nil {
		t.Fatal(err)
	}
	replaced := identity.record
	replaced.AuthorityEpoch = strings.Repeat("8", 64)
	replaced.RecordDigest = windowsRelayCapacityIdentityDigest(replaced)
	raw, _ := json.Marshal(replaced)
	if err := os.WriteFile(filepath.Join(identity.root, windowsRelayCapacityIdentityFile), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := journal.read(); err == nil {
		t.Fatal("already-open journal retained a replaced valid Host identity")
	}
	if _, err := openWindowsRelayCapacitySchemaJournal(identity, owner); err == nil {
		t.Fatal("stale identity handle accepted current replacement")
	}
}

func TestWindowsRelayCapacityFirstIntentCannotBeRebound(t *testing.T) {
	control, owner, _, identity, journal := testWindowsRelayCapacityFirstSchema(t)
	intent, err := windowsRelayCapacityReadFirstIntent(control, identity.record.Project, owner)
	if err != nil {
		t.Fatal(err)
	}
	intent.Generation = strings.Repeat("9", 64)
	intent.RecordDigest = windowsRelayCapacityFirstIntentDigest(intent)
	raw, _ := json.Marshal(intent)
	if err := os.WriteFile(filepath.Join(control, windowsRelayCapacityFirstIntentFile), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := openWindowsRelayCapacityHostIdentity(control, identity.record.Project, owner); err == nil {
		t.Fatal("changed but valid first-intent digest rebound Host identity")
	}
	if _, _, err := journal.read(); err == nil {
		t.Fatal("already-open journal retained a rebound first intent")
	}
}
