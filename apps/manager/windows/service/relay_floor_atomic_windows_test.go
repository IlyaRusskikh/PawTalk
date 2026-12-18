//go:build windows

package main

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func testWindowsRelayFloorOwner(handle windows.Handle) bool {
	security, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := security.Owner()
	if err != nil || owner == nil {
		return false
	}
	// An elevated hosted runner may assign its temporary files to the
	// Administrators group instead of the current user's SID. Production
	// verification separately requires a protected control-tree descriptor.
	if owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) || owner.IsWellKnown(windows.WinLocalSystemSid) {
		return true
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	return err == nil && owner.Equals(user.User.Sid)
}

func TestWindowsRelayFloorReadOnlyDoesNotProvisionOrWrite(t *testing.T) {
	root := windowsRelayQualifiedTestDirectory(t)
	path := filepath.Join(root, "control")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if reader, err := openWindowsRelayFloorDirectoryReadOnly(path, testWindowsRelayFloorOwner); err == nil {
		reader.close()
		t.Fatal("read-only inspection created the absent floor lock")
	}
	lockPath := filepath.Join(path, "relay-floor-write.lock")
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("read-only inspection changed floor directory: %v", err)
	}
	writer, err := openWindowsRelayFloorDirectory(path, testWindowsRelayFloorOwner)
	if err != nil {
		t.Fatal(err)
	}
	original := []byte("verified floor")
	if err := writer.writeCAS([32]byte{}, original); err != nil {
		t.Fatal(err)
	}
	writer.close()
	reader, err := openWindowsRelayFloorDirectoryReadOnly(path, testWindowsRelayFloorOwner)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.close()
	if actual, err := reader.readCurrent(); err != nil || string(actual) != string(original) {
		t.Fatalf("read-only F: %q, %v", actual, err)
	}
	if err := reader.writeCAS(sha256.Sum256(original), []byte("changed")); err == nil {
		t.Fatal("read-only handle changed F")
	}
	if next, err := openWindowsRelayFloorDirectory(path, testWindowsRelayFloorOwner); err == nil {
		next.close()
		t.Fatal("writer opened during read-only snapshot")
	}
}

func TestWindowsRelayExistingFloorWriterDoesNotRecreateLostLock(t *testing.T) {
	root := windowsRelayQualifiedTestDirectory(t)
	path := filepath.Join(root, "control")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if writer, err := openWindowsRelayFloorDirectoryExisting(path, testWindowsRelayFloorOwner); err == nil {
		writer.close()
		t.Fatal("existing writer created absent floor lock")
	}
	lockPath := filepath.Join(path, "relay-floor-write.lock")
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("failed existing open changed control directory: %v", err)
	}
	initializer, err := openWindowsRelayFloorDirectory(path, testWindowsRelayFloorOwner)
	if err != nil {
		t.Fatal(err)
	}
	initializer.close()
	writer, err := openWindowsRelayFloorDirectoryExisting(path, testWindowsRelayFloorOwner)
	if err != nil {
		t.Fatal(err)
	}
	writer.close()
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	if writer, err := openWindowsRelayFloorDirectoryExisting(path, testWindowsRelayFloorOwner); err == nil {
		writer.close()
		t.Fatal("existing writer silently repaired lost floor lock")
	}
}

func TestWindowsRelayFloorNativeCASAndRestart(t *testing.T) {
	root := windowsRelayQualifiedTestDirectory(t)
	path := filepath.Join(root, "control")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	writer, err := openWindowsRelayFloorDirectory(path, testWindowsRelayFloorOwner)
	if err != nil {
		t.Fatal(err)
	}
	first := []byte("first qualified F")
	if err := writer.writeCAS([32]byte{}, first); err != nil {
		t.Fatal(err)
	}
	if err := writer.writeCAS([32]byte{}, []byte("wrong")); err == nil {
		t.Fatal("stale missing-F CAS")
	}
	if err := writer.writeCAS(sha256.Sum256(first), []byte("second qualified F")); err != nil {
		t.Fatal(err)
	}
	writer.close()
	writer, err = openWindowsRelayFloorDirectory(path, testWindowsRelayFloorOwner)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.close()
	read, err := writer.readCurrent()
	if err != nil || string(read) != "second qualified F" {
		t.Fatalf("reopen: %q, %v", read, err)
	}
	if err := writer.writeCAS(sha256.Sum256(first), []byte("rollback")); err == nil {
		t.Fatal("old F CAS")
	}
}

func TestWindowsRelayFloorWriterReportsReadyStage(t *testing.T) {
	root := windowsRelayQualifiedTestDirectory(t)
	path := filepath.Join(root, "control")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	var stage uint32
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	securityDescriptor, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;GA;;;" + sid + ")")
	if err != nil {
		t.Fatal(err)
	}
	security := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: securityDescriptor}
	writer, err := openWindowsRelayFloorDirectoryMode(path, testWindowsRelayFloorOwner, true, true,
		func(value uint32) { stage = value }, security)
	if err != nil {
		t.Fatalf("stage %d: %v", stage, err)
	}
	defer writer.close()
	if stage != 39 {
		t.Fatalf("verified writer stopped at stage %d", stage)
	}
	actual, err := windows.GetSecurityInfo(writer.lock, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	flags, _, err := actual.Control()
	if err != nil || flags&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("new native lock did not receive its protected ACL")
	}
	if err := writer.writeCAS([32]byte{}, []byte("protected native floor")); err != nil {
		t.Fatal(err)
	}
	floor, err := windows.CreateFile(wide(filepath.Join(path, windowsRelayFloorFilename)),
		windows.READ_CONTROL, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(floor)
	actual, err = windows.GetSecurityInfo(floor, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	flags, _, err = actual.Control()
	if err != nil || flags&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("native floor content did not receive its protected ACL")
	}
}

func TestWindowsRelayFloorRejectsWrongExpectedBytes(t *testing.T) {
	root := windowsRelayQualifiedTestDirectory(t)
	path := filepath.Join(root, "control")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	writer, err := openWindowsRelayFloorDirectory(path, testWindowsRelayFloorOwner)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.close()
	if err := writer.writeCAS([32]byte{}, []byte("original")); err != nil {
		t.Fatal(err)
	}
	if err := writer.writeCAS(sha256.Sum256([]byte("foreign")), []byte("overwrite")); err == nil {
		t.Fatal("foreign F accepted")
	}
}

func TestWindowsRelayFloorControlDescriptorExcludesServerWrites(t *testing.T) {
	valid, err := descriptor("GRGX")
	if err != nil || !windowsRelayFloorControlDescriptor(valid) {
		t.Fatalf("protected Manager control ACL rejected: %v", err)
	}
	// NTFS can split the inherited read ACE into an effective mapped ACE and
	// an inherit-only generic ACE. The installed Host must accept that exact
	// expansion while still rejecting any LocalService write permission.
	split, err := windows.SecurityDescriptorFromString("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" +
		"(A;;0x1200a9;;;LS)(A;OICIIO;GRGX;;;LS)")
	if err != nil || !windowsRelayFloorControlDescriptor(split) {
		t.Fatalf("read-only NTFS ACL expansion rejected: %v", err)
	}
	for name, sddl := range map[string]string{
		"LocalService write":    "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;LS)",
		"split inherited write": "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;LS)(A;OICIIO;GW;;;LS)",
		"public write":          "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;LS)(A;OICI;GW;;;BU)",
		"unprotected":           "O:BAG:BAD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;LS)",
		"missing administrator": "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;GRGX;;;LS)",
	} {
		t.Run(name, func(t *testing.T) {
			security, err := windows.SecurityDescriptorFromString(sddl)
			if err != nil {
				t.Fatal(err)
			}
			if windowsRelayFloorControlDescriptor(security) {
				t.Fatal("unsafe control ACL accepted")
			}
		})
	}
}
