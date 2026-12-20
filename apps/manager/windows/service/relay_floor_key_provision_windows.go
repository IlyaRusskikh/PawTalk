//go:build windows

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

const windowsRelayHostCutoverFilename = "relay-host-authority-cutover-v1.json"

type windowsRelayHostCutoverIntent struct {
	Schema    int    `json:"schema"`
	Phase     string `json:"phase"`
	Operation string `json:"operation"`
	Floor     string `json:"floor"`
}

// The marker is a negative legacy-writer fence, not authority to open Relay.
// A future installed coordinator must durably create it before key creation.
func (dir *windowsRelayFloorDirectory) requireHostCutoverIntent(owner *windows.SID, operation string, floor []byte) error {
	if dir == nil || dir.handle == 0 || owner == nil || !owner.IsValid() ||
		!windowsRelayFloorOperation.MatchString(operation) || len(floor) == 0 {
		return errWindowsRelayFloorKey
	}
	path := filepath.Join(dir.path, windowsRelayHostCutoverFilename)
	handle, err := openWindowsRelayRetirementChild(dir.handle, windowsRelayHostCutoverFilename, false,
		windows.GENERIC_READ|windows.READ_CONTROL, windows.FILE_SHARE_READ, windows.FILE_OPEN, nil)
	if err != nil {
		return errWindowsRelayFloorKey
	}
	if _, exact := windowsRelayFinalLaunchPath(handle, path, false); !exact ||
		!windowsRelayFloorKeySecurity(handle, owner, false) {
		windows.CloseHandle(handle)
		return errWindowsRelayFloorKey
	}
	if _, err := windowsRelayRetirementObject(handle, false); err != nil {
		windows.CloseHandle(handle)
		return errWindowsRelayFloorKey
	}
	file := os.NewFile(uintptr(handle), path)
	raw, readErr := io.ReadAll(io.LimitReader(file, 513))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(raw) == 0 || len(raw) > 512 {
		return errWindowsRelayFloorKey
	}
	var intent windowsRelayHostCutoverIntent
	if json.Unmarshal(raw, &intent) != nil {
		return errWindowsRelayFloorKey
	}
	canonical, err := json.Marshal(intent)
	if err != nil || !bytes.Equal(raw, canonical) || intent.Schema != 1 || intent.Phase != "PREPARED" ||
		intent.Operation != operation || intent.Floor != windowsRelayFloorDigest(floor) {
		return errWindowsRelayFloorKey
	}
	return nil
}

// prepareHostCutoverIntentForOwner durably installs the negative legacy-writer
// fence before first key creation. The installed coordinator must stop every
// historical writer and qualify the live F before calling this primitive.
// An existing or partial marker is never overwritten with a new operation.
func (dir *windowsRelayFloorDirectory) prepareHostCutoverIntentForOwner(owner *windows.SID,
	operation string, verifyLive func([]byte) bool) error {
	return dir.prepareHostCutoverIntentForOwnerWithStage(owner, operation, verifyLive, nil)
}

func (dir *windowsRelayFloorDirectory) prepareHostCutoverIntentForOwnerWithStage(owner *windows.SID,
	operation string, verifyLive func([]byte) bool, stage func(uint32)) error {
	mark := func(value uint32) {
		if stage != nil {
			stage(value)
		}
	}
	mark(1)
	if dir == nil || !dir.writable || dir.handle == 0 || dir.lock == 0 || dir.verify == nil ||
		owner == nil || !owner.IsValid() || !windowsRelayFloorOperation.MatchString(operation) ||
		verifyLive == nil || !dir.verify(dir.handle) {
		return errWindowsRelayFloorKey
	}
	mark(2)
	current, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !current.User.Sid.Equals(owner) {
		return errWindowsRelayFloorKey
	}
	mark(3)
	prior, err := dir.readCurrent()
	if err != nil {
		return errWindowsRelayFloorKey
	}
	mark(31)
	if !validWindowsRelayFloorBaseline(prior, operation) {
		return errWindowsRelayFloorKey
	}
	mark(32)
	if !verifyLive(prior) {
		return errWindowsRelayFloorKey
	}
	mark(33)
	mark(4)
	records, err := dir.readLineage()
	if err != nil || records != nil {
		return errWindowsRelayFloorKey
	}
	mark(5)
	// A key directory is itself evidence of a prior cutover attempt. It cannot
	// be treated as an empty installation if the intent went missing.
	if _, err := os.Lstat(filepath.Join(dir.path, windowsRelayFloorKeyDirectory)); !errors.Is(err, os.ErrNotExist) {
		return errWindowsRelayFloorKey
	}
	path := filepath.Join(dir.path, windowsRelayHostCutoverFilename)
	mark(6)
	if _, err := os.Lstat(path); err == nil {
		return dir.requireHostCutoverIntent(owner, operation, prior)
	} else if !errors.Is(err, os.ErrNotExist) {
		return errWindowsRelayFloorKey
	}
	mark(7)
	security, err := windows.SecurityDescriptorFromString("O:" + owner.String() +
		"D:P(A;;GA;;;" + owner.String() + ")")
	if err != nil {
		return errWindowsRelayFloorKey
	}
	attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: security}
	mark(8)
	handle, err := windows.CreateFile(wide(path), windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL,
		0, &attributes, windows.CREATE_NEW, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_WRITE_THROUGH, 0)
	if err != nil {
		return errors.Join(errWindowsRelayFloorKey, err)
	}
	mark(9)
	// Any failure after CREATE_NEW leaves a visible fence for manual recovery.
	if _, exact := windowsRelayFinalLaunchPath(handle, path, false); !exact ||
		!windowsRelayFloorKeySecurity(handle, owner, false) {
		windows.CloseHandle(handle)
		return errWindowsRelayFloorKey
	}
	if _, err := windowsRelayRetirementObject(handle, false); err != nil {
		windows.CloseHandle(handle)
		return errors.Join(errWindowsRelayFloorKey, err)
	}
	mark(10)
	encoded, err := json.Marshal(windowsRelayHostCutoverIntent{Schema: 1, Phase: "PREPARED",
		Operation: operation, Floor: windowsRelayFloorDigest(prior)})
	if err != nil || len(encoded) > 512 {
		windows.CloseHandle(handle)
		return errWindowsRelayFloorKey
	}
	file := os.NewFile(uintptr(handle), path)
	mark(11)
	count, writeErr := file.Write(encoded)
	if writeErr == nil && count == len(encoded) {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil || count != len(encoded) {
		return errors.Join(errWindowsRelayFloorKey, writeErr, closeErr)
	}
	mark(12)
	if err := windows.FlushFileBuffers(dir.handle); err != nil {
		return errors.Join(errWindowsRelayFloorKey, err)
	}
	mark(13)
	if !verifyLive(prior) || dir.requireHostCutoverIntent(owner, operation, prior) != nil {
		return errWindowsRelayFloorKey
	}
	return nil
}

// This isolated cutover primitive has no production caller. The caller must
// first persist a negative launch fence, stop historical writers, and supply
// an independently verified live installation predicate. Once the directory
// exists, any failure is recovery, never permission to generate another key.
func (dir *windowsRelayFloorDirectory) provisionHostKeyForOwner(owner *windows.SID,
	operation string, verifyLive func([]byte) bool) error {
	return dir.provisionHostKeyForOwnerWithStage(owner, operation, verifyLive, nil)
}

func (dir *windowsRelayFloorDirectory) provisionHostKeyForOwnerWithStage(owner *windows.SID,
	operation string, verifyLive func([]byte) bool, stage func(uint32)) error {
	mark := func(value uint32) {
		if stage != nil {
			stage(value)
		}
	}
	mark(26)
	if dir == nil || !dir.writable || dir.handle == 0 || dir.lock == 0 || dir.verify == nil ||
		owner == nil || !owner.IsValid() || !windowsRelayFloorOperation.MatchString(operation) || verifyLive == nil ||
		!dir.verify(dir.handle) {
		return errWindowsRelayFloorKey
	}
	current, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !current.User.Sid.Equals(owner) {
		return errWindowsRelayFloorKey
	}
	mark(27)
	prior, err := dir.readCurrent()
	if err != nil || len(prior) == 0 || !validWindowsRelayFloorBaseline(prior, operation) ||
		!verifyLive(prior) || dir.requireHostCutoverIntent(owner, operation, prior) != nil {
		return errWindowsRelayFloorKey
	}
	mark(28)
	records, err := dir.readLineage()
	if err != nil || records != nil {
		return errWindowsRelayFloorKey
	}
	keyPath := filepath.Join(dir.path, windowsRelayFloorKeyDirectory)
	folderSecurity, err := windows.SecurityDescriptorFromString("O:" + owner.String() +
		"D:P(A;OICI;GA;;;" + owner.String() + ")")
	if err != nil {
		return errWindowsRelayFloorKey
	}
	attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: folderSecurity}
	mark(29)
	if err := windows.CreateDirectory(wide(keyPath), &attributes); err != nil {
		return errors.Join(errWindowsRelayFloorKey, err)
	}
	// Do not remove the directory on any later error: it is the persistent
	// evidence that first activation was attempted.
	mark(30)
	folder, err := openWindowsRelayRetirementChild(dir.handle, windowsRelayFloorKeyDirectory, true,
		windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL, windows.FILE_SHARE_READ,
		windows.FILE_OPEN, nil)
	if err != nil {
		return errors.Join(errWindowsRelayFloorKey, err)
	}
	defer func() {
		if folder != 0 {
			windows.CloseHandle(folder)
		}
	}()
	if _, exact := windowsRelayFinalLaunchPath(folder, keyPath, true); !exact ||
		!windowsRelayFloorKeySecurity(folder, owner, true) {
		return errWindowsRelayFloorKey
	}
	if _, err := windowsRelayRetirementObject(folder, true); err != nil {
		return errors.Join(errWindowsRelayFloorKey, err)
	}
	mark(31)
	if err := windows.FlushFileBuffers(dir.handle); err != nil {
		return errors.Join(errWindowsRelayFloorKey, err)
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil || key == [32]byte{} {
		return errors.Join(errWindowsRelayFloorKey, err)
	}
	defer clear(key[:])
	mark(32)
	blob, err := credentialBytes(key[:], false)
	if err != nil || len(blob) == 0 || len(blob) > windowsRelayFloorKeyMaxBlob {
		clear(blob)
		return errWindowsRelayFloorKey
	}
	wire := make([]byte, len(windowsRelayFloorKeyMagic)+2+len(blob))
	copy(wire, windowsRelayFloorKeyMagic)
	binary.BigEndian.PutUint16(wire[len(windowsRelayFloorKeyMagic):], uint16(len(blob)))
	copy(wire[len(windowsRelayFloorKeyMagic)+2:], blob)
	clear(blob)
	defer clear(wire)
	fileSecurity, err := windows.SecurityDescriptorFromString("O:" + owner.String() +
		"D:P(A;;GA;;;" + owner.String() + ")")
	if err != nil {
		return errWindowsRelayFloorKey
	}
	attributes.SecurityDescriptor = fileSecurity
	filePath := filepath.Join(keyPath, windowsRelayFloorKeyFilename)
	mark(33)
	handle, err := windows.CreateFile(wide(filePath), windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL,
		0, &attributes, windows.CREATE_NEW, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_WRITE_THROUGH, 0)
	if err != nil {
		return errors.Join(errWindowsRelayFloorKey, err)
	}
	mark(34)
	if _, exact := windowsRelayFinalLaunchPath(handle, filePath, false); !exact ||
		!windowsRelayFloorKeySecurity(handle, owner, false) {
		windows.CloseHandle(handle)
		return errWindowsRelayFloorKey
	}
	if _, err := windowsRelayRetirementObject(handle, false); err != nil {
		windows.CloseHandle(handle)
		return errors.Join(errWindowsRelayFloorKey, err)
	}
	mark(35)
	file := os.NewFile(uintptr(handle), filePath)
	count, writeErr := file.Write(wire)
	if writeErr == nil && count == len(wire) {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil || count != len(wire) {
		return errors.Join(errWindowsRelayFloorKey, writeErr, closeErr)
	}
	mark(36)
	if err := windows.FlushFileBuffers(folder); err != nil {
		return errors.Join(errWindowsRelayFloorKey, err)
	}
	// The reader deliberately opens the key directory with read-only sharing.
	// Release our creation handle before that independent readback.
	if err := windows.CloseHandle(folder); err != nil {
		return errors.Join(errWindowsRelayFloorKey, err)
	}
	folder = 0
	mark(37)
	readback, err := readWindowsRelayFloorHostKeyForOwner(dir, owner)
	if err != nil || readback != key {
		clear(readback[:])
		return errWindowsRelayFloorKey
	}
	clear(readback[:])
	mark(38)
	if !verifyLive(prior) || dir.requireHostCutoverIntent(owner, operation, prior) != nil {
		return errWindowsRelayFloorKey
	}
	return dir.completeHostKeyProvisionForOwner(owner, operation, verifyLive)
}

// completeHostKeyProvisionForOwner resumes the same operation after the key
// file was durably created. It never creates or replaces a key. An incomplete
// key file, foreign lineage or changed F remains closed for operator recovery.
func (dir *windowsRelayFloorDirectory) completeHostKeyProvisionForOwner(owner *windows.SID,
	operation string, verifyLive func([]byte) bool) error {
	if dir == nil || !dir.writable || !windowsRelayFloorOperation.MatchString(operation) || verifyLive == nil {
		return errWindowsRelayFloorKey
	}
	key, err := readWindowsRelayFloorHostKeyForOwner(dir, owner)
	if err != nil {
		return errWindowsRelayFloorKey
	}
	defer clear(key[:])
	prior, err := dir.readCurrent()
	if err != nil || !verifyLive(prior) || dir.requireHostCutoverIntent(owner, operation, prior) != nil {
		return errWindowsRelayFloorKey
	}
	records, err := dir.readLineage()
	if err != nil {
		return errWindowsRelayFloorKey
	}
	if records == nil {
		if err := dir.establishVerifiedLineage(operation, key, verifyLive); err != nil {
			// The append may have committed even if its acknowledgement failed.
			// The caller may retry this exact operation after reopening.
			return errWindowsRelayFloorKey
		}
	}
	snapshot, err := dir.readVerifiedSnapshot(key)
	if err != nil || snapshot.state != windowsRelayFloorClean || len(snapshot.records) != 1 ||
		snapshot.records[0].Phase != "BASELINE" || snapshot.records[0].Operation != operation ||
		!bytes.Equal(snapshot.raw, snapshot.records[0].AfterRaw) || !verifyLive(snapshot.raw) {
		return errWindowsRelayFloorKey
	}
	return nil
}
