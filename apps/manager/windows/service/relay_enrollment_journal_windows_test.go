package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func testEnrollmentJournalRoot(t *testing.T) string {
	t.Helper()
	root := windowsRelayQualifiedTestDirectory(t)
	if err := os.MkdirAll(filepath.Dir(windowsRelayEnrollmentPath(root)), 0700); err != nil {
		t.Fatal(err)
	}
	return root
}

func testEnrollmentJournalOwner(t *testing.T) *windows.SID {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return user.User.Sid
}

func testEnrollmentJournalIdentity() windowsRelayEnrollmentJournalIdentity {
	return windowsRelayEnrollmentJournalIdentity{
		OperationID: strings.Repeat("a", 32), Project: "pawtalk-123456abcdef", RelayID: strings.Repeat("b", 64),
		Generation: strings.Repeat("c", 64), AuthorityDigest: strings.Repeat("d", 64), WrapperPID: 17, WrapperCreated: 133700000000000001,
	}
}

func TestWindowsRelayEnrollmentJournalReopen(t *testing.T) {
	root := testEnrollmentJournalRoot(t)
	owner := testEnrollmentJournalOwner(t)
	identity := testEnrollmentJournalIdentity()
	current := func() bool { return true }
	if _, err := pinWindowsRelayEnrollmentJournalForOwner(root, false, owner); !errors.Is(err, errWindowsRelayEnrollmentJournalAbsent) {
		t.Fatalf("missing journal: %v", err)
	}
	journal, err := pinWindowsRelayEnrollmentJournalForOwner(root, true, owner)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(journal.close)
	if phase, err := journal.read(identity); phase != "" || !errors.Is(err, errWindowsRelayEnrollmentJournalAbsent) {
		t.Fatalf("new journal = %v, %v", phase, err)
	}
	if err := journal.append(identity, windowsRelayEnrollmentFenceCreated, current); !errors.Is(err, errWindowsRelayEnrollmentJournalTransition) {
		t.Fatalf("skipped preparation: %v", err)
	}
	if err := journal.append(identity, windowsRelayEnrollmentPrepared, nil); !errors.Is(err, errWindowsRelayEnrollmentJournalTransition) {
		t.Fatalf("missing authority: %v", err)
	}

	for index, expected := range windowsRelayEnrollmentPhases {
		if err := journal.append(identity, expected, current); err != nil {
			t.Fatalf("write %v: %v", expected, err)
		}
		if err := journal.append(identity, expected, current); !errors.Is(err, errWindowsRelayEnrollmentJournalTransition) {
			t.Fatalf("overwrite %v: %v", expected, err)
		}
		journal.close()
		journal, err = pinWindowsRelayEnrollmentJournalForOwner(root, false, owner)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(journal.close)
		last, readErr := journal.read(identity)
		if last != expected || (index < len(windowsRelayEnrollmentPhases)-1 &&
			!errors.Is(readErr, errWindowsRelayEnrollmentJournalUnfinished)) ||
			(index == len(windowsRelayEnrollmentPhases)-1 && readErr != nil) {
			t.Fatalf("reopened %v = %v, %v", expected, last, readErr)
		}
	}
	for _, wrong := range []func(*windowsRelayEnrollmentJournalIdentity){
		func(identity *windowsRelayEnrollmentJournalIdentity) { identity.OperationID = strings.Repeat("e", 32) },
		func(identity *windowsRelayEnrollmentJournalIdentity) { identity.Project = "pawtalk-123456abcdef0" },
		func(identity *windowsRelayEnrollmentJournalIdentity) {
			identity.AuthorityDigest = strings.Repeat("f", 64)
		},
		func(identity *windowsRelayEnrollmentJournalIdentity) { identity.WrapperPID++ },
		func(identity *windowsRelayEnrollmentJournalIdentity) { identity.WrapperCreated++ },
	} {
		other := identity
		wrong(&other)
		if phase, err := journal.read(other); phase != "" || !errors.Is(err, errWindowsRelayEnrollmentJournalIdentity) {
			t.Fatalf("foreign journal = %v, %v", phase, err)
		}
	}
}

func testEnrollmentJournalRawPhase(t *testing.T, journal *windowsRelayEnrollmentJournal, name string, body []byte, extraACL string) {
	t.Helper()
	descriptor, err := windows.SecurityDescriptorFromString("O:" + journal.owner.String() +
		"D:P(A;;FA;;;" + journal.owner.String() + ")" + extraACL)
	if err != nil {
		t.Fatal(err)
	}
	security := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	handle, err := windows.CreateFile(wide(filepath.Join(journal.path, name)), windows.GENERIC_WRITE, 0, &security,
		windows.CREATE_NEW, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(err)
	}
	var count uint32
	writeErr := windows.WriteFile(handle, body, &count, nil)
	if err := errors.Join(writeErr, windows.CloseHandle(handle)); err != nil || int(count) != len(body) {
		t.Fatalf("fixture write %v, %d", err, count)
	}
}

func TestWindowsRelayEnrollmentJournalRejectsDamagedPrefix(t *testing.T) {
	identity := testEnrollmentJournalIdentity()
	valid, err := json.Marshal(windowsRelayEnrollmentJournalRecord{1, identity, windowsRelayEnrollmentMarkerPublished})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, filename, extraACL string
		body                     []byte
		withPrepared             bool
		err                      error
	}{
		{"gap", windowsRelayEnrollmentPhaseFiles[1], "", append(valid, '\n'), false, errWindowsRelayEnrollmentJournalGap},
		{"partial", windowsRelayEnrollmentPhaseFiles[1], "", valid[:len(valid)/2], true, errWindowsRelayEnrollmentJournalCorrupt},
		{"valid-body-with-extra-byte", windowsRelayEnrollmentPhaseFiles[1], "", append(valid, '\n', ' '), true, errWindowsRelayEnrollmentJournalCorrupt},
		{"extra-file", "01-other.json", "", append(valid, '\n'), true, errWindowsRelayEnrollmentJournalCorrupt},
		{"wrong-acl", windowsRelayEnrollmentPhaseFiles[1], "(A;;FR;;;WD)", append(valid, '\n'), true, errWindowsRelayEnrollmentJournalCorrupt},
		{"oversize", windowsRelayEnrollmentPhaseFiles[1], "", make([]byte, windowsRelayEnrollmentJournalRecordLimit+1), true, errWindowsRelayEnrollmentJournalCorrupt},
	}
	for _, scenario := range cases {
		t.Run(scenario.name, func(t *testing.T) {
			root := testEnrollmentJournalRoot(t)
			journal, err := pinWindowsRelayEnrollmentJournalForOwner(root, true, testEnrollmentJournalOwner(t))
			if err != nil {
				t.Fatal(err)
			}
			defer journal.close()
			if scenario.withPrepared {
				if err := journal.append(identity, windowsRelayEnrollmentPrepared, func() bool { return true }); err != nil {
					t.Fatal(err)
				}
			}
			testEnrollmentJournalRawPhase(t, journal, scenario.filename, scenario.body, scenario.extraACL)
			if phase, err := journal.read(identity); phase != "" || !errors.Is(err, scenario.err) {
				t.Fatalf("damaged read = %v, %v", phase, err)
			}
			if err := journal.append(identity, windowsRelayEnrollmentEnrolled, func() bool { return true }); !errors.Is(err, scenario.err) {
				t.Fatalf("advanced damaged operation: %v", err)
			}
			stillThere, err := os.ReadFile(filepath.Join(journal.path, scenario.filename))
			if err != nil || string(stillThere) != string(scenario.body) {
				t.Fatal("inspection unexpectedly changed the record")
			}
		})
	}
}

func TestWindowsRelayEnrollmentJournalRejectsForeignDirectoryAndRevokedAuthority(t *testing.T) {
	root := testEnrollmentJournalRoot(t)
	owner := testEnrollmentJournalOwner(t)
	path := filepath.Join(filepath.Dir(windowsRelayEnrollmentPath(root)), "relay-windows-enrollment-journal")
	if !owner.IsWellKnown(windows.WinLocalSystemSid) {
		if _, err := pinWindowsRelayEnrollmentJournal(root, true); err == nil {
			t.Fatal("non-System actor reached the production journal")
		}
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := pinWindowsRelayEnrollmentJournalForOwner(root, true, owner); !errors.Is(err, errWindowsRelayEnrollmentJournalCorrupt) {
		t.Fatalf("ordinary directory gained journal privileges: %v", err)
	}

	root = testEnrollmentJournalRoot(t)
	journal, err := pinWindowsRelayEnrollmentJournalForOwner(root, true, owner)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.close()
	calls := 0
	identity := testEnrollmentJournalIdentity()
	if err := journal.append(identity, windowsRelayEnrollmentPrepared, func() bool {
		calls++
		return calls == 1
	}); !errors.Is(err, errWindowsRelayEnrollmentJournalTransition) {
		t.Fatalf("revoked append = %v", err)
	}
	if phase, err := journal.read(identity); phase != windowsRelayEnrollmentPrepared ||
		!errors.Is(err, errWindowsRelayEnrollmentJournalUnfinished) {
		t.Fatalf("write-through record after revocation = %v, %v", phase, err)
	}
}
