//go:build windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"pawtalk/manager-host/relayfloor"

	"golang.org/x/sys/windows"
)

func fixtureWindowsRelayHostKey(t *testing.T, folderExtra, fileExtra string) (*windowsRelayFloorDirectory, []byte, *windows.SID) {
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
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	owner := user.User.Sid
	if key, err := readWindowsRelayFloorHostKeyForOwner(dir, owner); err == nil || key != [32]byte{} {
		t.Fatal("created a missing Host key during read")
	}
	folderSecurity, err := windows.SecurityDescriptorFromString("O:" + owner.String() +
		"D:P(A;OICI;GA;;;" + owner.String() + ")" + folderExtra)
	if err != nil {
		t.Fatal(err)
	}
	attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: folderSecurity}
	folder := filepath.Join(control, windowsRelayFloorKeyDirectory)
	if err := windows.CreateDirectory(wide(folder), &attributes); err != nil {
		t.Fatal(err)
	}
	fileSecurity, err := windows.SecurityDescriptorFromString("O:" + owner.String() +
		"D:P(A;;GA;;;" + owner.String() + ")" + fileExtra)
	if err != nil {
		t.Fatal(err)
	}
	attributes.SecurityDescriptor = fileSecurity
	keyPath := filepath.Join(folder, windowsRelayFloorKeyFilename)
	handle, err := windows.CreateFile(wide(keyPath), windows.GENERIC_WRITE, 0, &attributes,
		windows.CREATE_NEW, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_WRITE_THROUGH, 0)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := bytes.Repeat([]byte{0x5a}, 32)
	blob, err := credentialBytes(plaintext, false)
	if err != nil || len(blob) > windowsRelayFloorKeyMaxBlob {
		windows.CloseHandle(handle)
		t.Fatalf("fixture DPAPI protection failed: %v", err)
	}
	wire := append([]byte(windowsRelayFloorKeyMagic), 0, 0)
	binary.BigEndian.PutUint16(wire[len(windowsRelayFloorKeyMagic):], uint16(len(blob)))
	wire = append(wire, blob...)
	file := os.NewFile(uintptr(handle), keyPath)
	if _, err := file.Write(wire); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Sync(); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	return dir, plaintext, owner
}

func TestWindowsRelayHostKeyReadOnlyProtectedEnvelope(t *testing.T) {
	dir, plaintext, owner := fixtureWindowsRelayHostKey(t, "", "")
	key, err := readWindowsRelayFloorHostKeyForOwner(dir, owner)
	if err != nil || !bytes.Equal(key[:], plaintext) {
		t.Fatalf("protected Host key not read: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir.path, windowsRelayFloorLineageFilename)); !os.IsNotExist(err) {
		t.Fatal("read-only Host key access created lineage")
	}
	keyPath := filepath.Join(dir.path, windowsRelayFloorKeyDirectory, windowsRelayFloorKeyFilename)
	if err := os.Link(keyPath, keyPath+".link"); err != nil {
		t.Fatal(err)
	}
	if _, err := readWindowsRelayFloorHostKeyForOwner(dir, owner); err == nil {
		t.Fatal("accepted hardlinked Host key")
	}
}

func TestWindowsRelayLifecycleRequiresHeldLiveFenceAndExactF(t *testing.T) {
	dir, plaintext, _ := fixtureWindowsRelayHostKey(t, "", "")
	before := testWindowsFloorRaw()
	if err := dir.writeCAS([32]byte{}, before); err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	copy(key[:], plaintext)
	if err := dir.establishVerifiedLineage(testWindowsFloorOperation, key,
		func(raw []byte) bool { return bytes.Equal(raw, before) }); err != nil {
		t.Fatal(err)
	}
	command := relayfloor.Command{Kind: relayfloor.Prepare, Project: testWindowsFloorProject,
		RelayID: strings.Repeat("d", 64), Generation: strings.Repeat("a", 64),
		Head:      relayfloor.Head{Revision: 1, Operation: strings.Repeat("b", 64), Digest: strings.Repeat("c", 64)},
		Successor: relayfloor.Head{Revision: 2, Operation: strings.Repeat("e", 64), Digest: strings.Repeat("f", 64)}}
	operation := "abcdef0123456789abcdef0123456789"
	denied := func() (func(), error) { return nil, errWindowsRelayFloorAtomic }
	if err := dir.applyHostLifecycleHeld(nil, filepath.Dir(filepath.Dir(filepath.Dir(dir.path))), operation,
		command, sha256.Sum256(before), denied); err == nil {
		t.Fatal("accepted absent live lifecycle fence")
	}
	if current, err := dir.readCurrent(); err != nil || !bytes.Equal(current, before) {
		t.Fatal("denied transition changed F")
	}
	released := false
	hold := func() (func(), error) { return func() { released = true }, nil }
	read := func() (windowsRelayFloorSnapshot, error) { return dir.readVerifiedSnapshot(key) }
	apply := func() error { return dir.applyLifecycle(operation, command, key) }
	if err := dir.applyLifecycleHeldWithAccess(operation, command, sha256.Sum256([]byte("old F")),
		hold, read, apply); err == nil || !released {
		t.Fatal("accepted foreign expected F or failed to release fence")
	}
	released = false
	if err := dir.applyLifecycleHeldWithAccess(operation, command, sha256.Sum256(before),
		hold, read, apply); err != nil || !released {
		t.Fatalf("exact held transition failed: %v", err)
	}
	after, err := relayfloor.Plan(before, command)
	if err != nil {
		t.Fatal(err)
	}
	if current, err := dir.readCurrent(); err != nil || !bytes.Equal(current, after) {
		t.Fatal("exact held transition did not commit F")
	}
	if err := dir.applyLifecycleHeldWithAccess(operation, command, sha256.Sum256(before),
		hold, read, apply); err != nil {
		t.Fatalf("lost-response retry of the exact transition failed: %v", err)
	}
	if current, err := dir.readCurrent(); err != nil || !bytes.Equal(current, after) {
		t.Fatal("lost-response retry changed F")
	}
}

func TestWindowsRelayHostKeyRejectsAlternateProtectedTree(t *testing.T) {
	selectedDir, _, selectedOwner := fixtureWindowsRelayHostKey(t, "", "")
	alternateDir, _, alternateOwner := fixtureWindowsRelayHostKey(t, "", "")
	selected := filepath.Dir(filepath.Dir(filepath.Dir(selectedDir.path)))
	alternate := filepath.Dir(filepath.Dir(filepath.Dir(alternateDir.path)))
	if _, err := readWindowsRelayFloorHostKeyForOwner(selectedDir, selectedOwner); err != nil {
		t.Fatalf("selected protected key is unreadable: %v", err)
	}
	if _, err := readWindowsRelayFloorHostKeyForOwner(alternateDir, alternateOwner); err != nil {
		t.Fatalf("alternate protected key is unreadable: %v", err)
	}
	if !windowsRelayFloorMatchesSelectedRoot(selectedDir.path, selected) {
		t.Fatal("rejected the exact selected Manager control path")
	}
	if windowsRelayFloorMatchesSelectedRoot(alternateDir.path, selected) ||
		windowsRelayFloorMatchesSelectedRoot(selectedDir.path, alternate) ||
		windowsRelayFloorMatchesSelectedRoot(filepath.Join(selected, "var", "lib", "other-manager"), selected) ||
		windowsRelayFloorMatchesSelectedRoot(selectedDir.path, "") {
		t.Fatal("accepted an alternate control tree or an unselected Manager root")
	}
}

func TestWindowsRelayHostKeyCannotAdoptForeignLineage(t *testing.T) {
	dir, _, owner := fixtureWindowsRelayHostKey(t, "", "")
	before := testWindowsFloorRaw()
	if err := dir.writeCAS([32]byte{}, before); err != nil {
		t.Fatal(err)
	}
	foreign := sha256.Sum256([]byte("foreign Host lineage key"))
	if err := dir.establishVerifiedLineage(testWindowsFloorOperation, foreign,
		func(raw []byte) bool { return bytes.Equal(raw, before) }); err != nil {
		t.Fatal(err)
	}
	key, err := readWindowsRelayFloorHostKeyForOwner(dir, owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dir.readVerifiedSnapshot(key); err == nil {
		t.Fatal("accepted foreign Host lineage with locally protected key")
	}
}

func TestWindowsRelayHostKeyRejectsReparseFile(t *testing.T) {
	dir, _, owner := fixtureWindowsRelayHostKey(t, "", "")
	keyPath := filepath.Join(dir.path, windowsRelayFloorKeyDirectory, windowsRelayFloorKeyFilename)
	target := keyPath + ".target"
	if err := os.Rename(keyPath, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, keyPath); err != nil {
		t.Skipf("Windows symlink creation is unavailable: %v", err)
	}
	if key, err := readWindowsRelayFloorHostKeyForOwner(dir, owner); err == nil || key != [32]byte{} {
		t.Fatal("accepted reparse key path")
	}
}

func TestWindowsRelayHostKeyRejectsLocalServiceReadAndCorruption(t *testing.T) {
	for _, variant := range []struct{ name, folderExtra, fileExtra string }{
		{"LocalService directory read", "(A;;GRGX;;;LS)", ""},
		{"LocalService file read", "", "(A;;GR;;;LS)"},
	} {
		t.Run(variant.name, func(t *testing.T) {
			dir, _, owner := fixtureWindowsRelayHostKey(t, variant.folderExtra, variant.fileExtra)
			if key, err := readWindowsRelayFloorHostKeyForOwner(dir, owner); err == nil || key != [32]byte{} {
				t.Fatal("accepted Host key readable by LocalService")
			}
		})
	}
	dir, _, owner := fixtureWindowsRelayHostKey(t, "", "")
	path := filepath.Join(dir.path, windowsRelayFloorKeyDirectory, windowsRelayFloorKeyFilename)
	zeroBlob, err := credentialBytes(make([]byte, 32), false)
	if err != nil {
		t.Fatal(err)
	}
	zeroWire := append([]byte(windowsRelayFloorKeyMagic), 0, 0)
	binary.BigEndian.PutUint16(zeroWire[len(windowsRelayFloorKeyMagic):], uint16(len(zeroBlob)))
	zeroWire = append(zeroWire, zeroBlob...)
	for name, data := range map[string][]byte{
		"bad magic":      []byte("FOREIGN1\x00\x01x"),
		"short envelope": []byte(windowsRelayFloorKeyMagic),
		"bad DPAPI":      append([]byte(windowsRelayFloorKeyMagic), 0, 4, 1, 2, 3, 4),
		"oversized":      bytes.Repeat([]byte{0x33}, len(windowsRelayFloorKeyMagic)+2+windowsRelayFloorKeyMaxBlob+1),
		"zero key":       zeroWire,
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			if key, err := readWindowsRelayFloorHostKeyForOwner(dir, owner); err == nil || key != [32]byte{} {
				t.Fatal("accepted malformed Host key envelope")
			}
		})
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if key, err := readWindowsRelayFloorHostKeyForOwner(dir, owner); err == nil || key != [32]byte{} {
		t.Fatal("regenerated missing Host key")
	}
}
