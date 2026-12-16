//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"pawtalk/manager-host/relayfloor"

	"golang.org/x/sys/windows"
)

// Read-only EAR-25 prerequisite. Provisioning this key requires a separately
// qualified first-activation witness and has no production entry point yet.
// In particular, a missing key must never be replaced during normal startup.
const windowsRelayFloorKeyDirectory = "relay-host-authority"
const windowsRelayFloorKeyFilename = "lineage-key.v1"
const windowsRelayFloorKeyMagic = "PTRLYHK1"
const windowsRelayFloorKeyMaxBlob = 2048

var errWindowsRelayFloorKey = errors.New("Windows Relay Host lineage key is unavailable")

// The production reader is restricted to the installed protected control
// tree and LocalSystem. Admin-run test fixtures use the private owner-scoped
// primitive below; neither API creates a key, directory, or activation marker.
func windowsRelayFloorMatchesSelectedRoot(controlPath, selectedRoot string) bool {
	root, localRoot := windowsRelayLocalLaunchPath(selectedRoot)
	control, localControl := windowsRelayLocalLaunchPath(controlPath)
	return localRoot && localControl &&
		strings.EqualFold(control, filepath.Join(root, "var", "lib", "pawtalk-manager"))
}

// selectedRoot must come from the already qualified installed Manager service
// incarnation. The control tree's protected ACL alone is not an installation
// identity: another LocalSystem-owned tree could otherwise supply a foreign key.
func readWindowsRelayFloorHostKey(dir *windowsRelayFloorDirectory, selectedRoot string) ([32]byte, error) {
	denied := [32]byte{}
	if dir == nil || !windowsRelayFloorMatchesSelectedRoot(dir.path, selectedRoot) ||
		!windowsRelayExistingParkRoot(filepath.Clean(selectedRoot)) ||
		!windowsRelayFloorControlSecurity(dir.handle) {
		return denied, errWindowsRelayFloorKey
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return denied, errWindowsRelayFloorKey
	}
	return readWindowsRelayFloorHostKeyForOwner(dir, system)
}

func windowsRelayFloorKeySecurity(handle windows.Handle, owner *windows.SID, directory bool) bool {
	if handle == 0 || owner == nil || !owner.IsValid() {
		return false
	}
	security, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	actual, _, err := security.Owner()
	if err != nil || actual == nil || !actual.Equals(owner) {
		return false
	}
	dacl := windowsRelayParkDACL(security, 1)
	if dacl == nil {
		return false
	}
	flags := byte(0)
	if directory {
		flags = windows.CONTAINER_INHERIT_ACE | windows.OBJECT_INHERIT_ACE
	}
	ace, sid := readWindowsRelayParkACE(dacl, 0, flags)
	return ace != nil && sid != nil && sid.Equals(owner) &&
		(ace.Mask == windowsRelayFileAllAccess || ace.Mask == windows.GENERIC_ALL)
}

func readWindowsRelayFloorHostKeyForOwner(dir *windowsRelayFloorDirectory, owner *windows.SID) ([32]byte, error) {
	denied := [32]byte{}
	if dir == nil || dir.handle == 0 || dir.lock == 0 || dir.verify == nil || owner == nil || !owner.IsValid() ||
		!dir.verify(dir.handle) {
		return denied, errWindowsRelayFloorKey
	}
	current, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !current.User.Sid.Equals(owner) {
		return denied, errWindowsRelayFloorKey
	}
	keyDirectory := filepath.Join(dir.path, windowsRelayFloorKeyDirectory)
	folder, err := openWindowsRelayRetirementChild(dir.handle, windowsRelayFloorKeyDirectory, true,
		windows.GENERIC_READ|windows.READ_CONTROL, windows.FILE_SHARE_READ, windows.FILE_OPEN, nil)
	if err != nil {
		return denied, errWindowsRelayFloorKey
	}
	defer windows.CloseHandle(folder)
	if _, exact := windowsRelayFinalLaunchPath(folder, keyDirectory, true); !exact ||
		!windowsRelayFloorKeySecurity(folder, owner, true) {
		return denied, errWindowsRelayFloorKey
	}
	if _, err := windowsRelayRetirementObject(folder, true); err != nil {
		return denied, errWindowsRelayFloorKey
	}
	keyPath := filepath.Join(keyDirectory, windowsRelayFloorKeyFilename)
	handle, err := openWindowsRelayRetirementChild(folder, windowsRelayFloorKeyFilename, false,
		windows.GENERIC_READ|windows.READ_CONTROL, windows.FILE_SHARE_READ, windows.FILE_OPEN, nil)
	if err != nil {
		return denied, errWindowsRelayFloorKey
	}
	if _, exact := windowsRelayFinalLaunchPath(handle, keyPath, false); !exact ||
		!windowsRelayFloorKeySecurity(handle, owner, false) {
		windows.CloseHandle(handle)
		return denied, errWindowsRelayFloorKey
	}
	if _, err := windowsRelayRetirementObject(handle, false); err != nil {
		windows.CloseHandle(handle)
		return denied, errWindowsRelayFloorKey
	}
	file := os.NewFile(uintptr(handle), keyPath)
	wire, readErr := io.ReadAll(io.LimitReader(file, int64(len(windowsRelayFloorKeyMagic)+2+windowsRelayFloorKeyMaxBlob+1)))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(wire) < len(windowsRelayFloorKeyMagic)+3 ||
		len(wire) > len(windowsRelayFloorKeyMagic)+2+windowsRelayFloorKeyMaxBlob ||
		string(wire[:len(windowsRelayFloorKeyMagic)]) != windowsRelayFloorKeyMagic {
		return denied, errWindowsRelayFloorKey
	}
	length := int(binary.BigEndian.Uint16(wire[len(windowsRelayFloorKeyMagic):]))
	if length == 0 || length != len(wire)-len(windowsRelayFloorKeyMagic)-2 {
		return denied, errWindowsRelayFloorKey
	}
	key, err := credentialBytes(wire[len(windowsRelayFloorKeyMagic)+2:], true)
	if err != nil || len(key) != len(denied) {
		clear(key)
		return denied, errWindowsRelayFloorKey
	}
	copy(denied[:], key)
	clear(key)
	if denied == [32]byte{} {
		return [32]byte{}, errWindowsRelayFloorKey
	}
	return denied, nil
}

// These isolated native operations read an existing protected key and never
// provision one. No production command invokes them before first activation,
// live lifecycle evidence, and old-Manager compatibility are qualified.
func (dir *windowsRelayFloorDirectory) readHostVerifiedSnapshot(selectedRoot string) (windowsRelayFloorSnapshot, error) {
	key, err := readWindowsRelayFloorHostKey(dir, selectedRoot)
	if err != nil {
		return windowsRelayFloorSnapshot{}, err
	}
	defer clear(key[:])
	return dir.readVerifiedSnapshot(key)
}

func (dir *windowsRelayFloorDirectory) promoteHostProtocol(selectedRoot, project, operation string, target int) error {
	key, err := readWindowsRelayFloorHostKey(dir, selectedRoot)
	if err != nil {
		return err
	}
	defer clear(key[:])
	return dir.promoteProtocol(project, operation, target, key)
}

func (dir *windowsRelayFloorDirectory) applyHostLifecycle(selectedRoot, operation string, command relayfloor.Command) error {
	key, err := readWindowsRelayFloorHostKey(dir, selectedRoot)
	if err != nil {
		return err
	}
	defer clear(key[:])
	return dir.applyLifecycle(operation, command, key)
}

// applyHostLifecycleHeld binds a native F transition to a caller-held live
// lifecycle fence. The fence must cover the whole verified read and durable
// transition; a failed acquisition cannot mutate F. This is an internal Host
// primitive, not an operator command or a source of Relay authorization.
func (dir *windowsRelayFloorDirectory) applyHostLifecycleHeld(selectedRoot, operation string,
	command relayfloor.Command, expectedRawHash [32]byte,
	holdLive func() (func(), error)) error {
	return dir.applyLifecycleHeldWithAccess(operation, command, expectedRawHash, holdLive,
		func() (windowsRelayFloorSnapshot, error) { return dir.readHostVerifiedSnapshot(selectedRoot) },
		func() error { return dir.applyHostLifecycle(selectedRoot, operation, command) })
}

// Keep the fence and exact-F checks identical for the installed LocalSystem
// reader and owner-scoped native test fixtures. Only the wrapper above supplies
// the production key and selected-root checks.
func (dir *windowsRelayFloorDirectory) applyLifecycleHeldWithAccess(operation string,
	command relayfloor.Command, expectedRawHash [32]byte,
	holdLive func() (func(), error),
	read func() (windowsRelayFloorSnapshot, error), apply func() error) error {
	if dir == nil || expectedRawHash == [32]byte{} || holdLive == nil || read == nil || apply == nil {
		return errWindowsRelayFloorAtomic
	}
	release, err := holdLive()
	if err != nil || release == nil {
		return errWindowsRelayFloorAtomic
	}
	defer release()
	snapshot, err := read()
	if err != nil {
		return errWindowsRelayFloorAtomic
	}
	if snapshot.state == windowsRelayFloorClean {
		if sha256.Sum256(snapshot.raw) != expectedRawHash {
			// A lost acknowledgement after APPLIED may retry the same exact
			// operation; the authenticated predecessor is retained in INTENT.
			if len(snapshot.records) < 3 {
				return errWindowsRelayFloorAtomic
			}
			last := snapshot.records[len(snapshot.records)-1]
			intent := snapshot.records[len(snapshot.records)-2]
			if last.Phase != "APPLIED" || last.Operation != operation ||
				intent.Phase != "INTENT" || intent.Operation != operation ||
				intent.Command == nil || *intent.Command != command ||
				sha256.Sum256(intent.BeforeRaw) != expectedRawHash {
				return errWindowsRelayFloorAtomic
			}
		}
	} else {
		last := snapshot.records[len(snapshot.records)-1]
		if last.Phase != "INTENT" || last.Operation != operation || last.Command == nil ||
			*last.Command != command || sha256.Sum256(last.BeforeRaw) != expectedRawHash ||
			(snapshot.state != windowsRelayFloorIntentBefore && snapshot.state != windowsRelayFloorIntentAfter) {
			return errWindowsRelayFloorAtomic
		}
	}
	return apply()
}
