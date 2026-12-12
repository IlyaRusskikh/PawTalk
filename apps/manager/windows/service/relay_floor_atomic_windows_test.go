//go:build windows

package main

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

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
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	return err == nil && owner.Equals(user.User.Sid)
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
