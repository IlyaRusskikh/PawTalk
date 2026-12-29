//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type windowsRelayProtectedResetResult struct {
	Schema       int    `json:"schema"`
	Project      string `json:"project"`
	RelayID      string `json:"relayId"`
	Generation   string `json:"generation"`
	OperationID  string `json:"operationId"`
	RecordedAtMS int64  `json:"recordedAtMs"`
}

func (result windowsRelayProtectedResetResult) valid() bool {
	return result.Schema == 1 && strings.HasPrefix(result.Project, "pawtalk-") &&
		windowsRelayLaunchHex(strings.TrimPrefix(result.Project, "pawtalk-"), 12) &&
		windowsRelayLaunchHex(result.RelayID, 64) && windowsRelayLaunchHex(result.Generation, 64) &&
		windowsRelayLaunchHex(result.OperationID, 64) && result.RecordedAtMS > 0 &&
		result.RecordedAtMS <= 1<<53-1
}

func decodeWindowsRelayProtectedResetResult(raw []byte) (windowsRelayProtectedResetResult, error) {
	var denied windowsRelayProtectedResetResult
	if len(raw) == 0 || len(raw) > 1024 || rejectDuplicateJSON(raw) != nil ||
		!windowsRelayResetExactObject(raw, "schema", "project", "relayId", "generation", "operationId", "recordedAtMs") {
		return denied, errWindowsRelayProtectedReset
	}
	var result windowsRelayProtectedResetResult
	if json.Unmarshal(raw, &result) != nil || !result.valid() {
		return denied, errWindowsRelayProtectedReset
	}
	return result, nil
}

func readWindowsRelayProtectedResetResult(path string) (windowsRelayProtectedResetResult, bool, error) {
	raw, err := readWindowsRelayPlanFileWithControlShare(path, 1024, windowsRelayFloorControlSecurity, true)
	if errors.Is(err, os.ErrNotExist) {
		return windowsRelayProtectedResetResult{}, false, nil
	}
	if err != nil {
		return windowsRelayProtectedResetResult{}, false, errWindowsRelayProtectedReset
	}
	record, err := decodeWindowsRelayProtectedResetResult(raw)
	return record, err == nil, err
}

func windowsRelayProtectedResetRecordedHeld(lease *windowsRelayHostOperationLease,
	project, relayID, generation, operation string) (bool, error) {
	if lease == nil || lease.file == 0 || !windowsRelayLaunchHex(operation, 64) {
		return false, errWindowsRelayProtectedReset
	}
	archive, found, err := readWindowsRelayProtectedResetResult(filepath.Join(lease.control,
		"relay-reset-result-"+operation+".json"))
	if err != nil {
		return false, errWindowsRelayProtectedReset
	}
	if found && (archive.Project != project || archive.RelayID != relayID ||
		archive.Generation != generation || archive.OperationID != operation) {
		return false, errWindowsRelayProtectedReset
	}
	current, currentFound, err := readWindowsRelayProtectedResetResult(filepath.Join(lease.control,
		"relay-reset-result.json"))
	if err != nil {
		return false, errWindowsRelayProtectedReset
	}
	if currentFound && current.OperationID == operation && (!found || current != archive) {
		return false, errWindowsRelayProtectedReset
	}
	return found, nil
}

// Write a fully flushed temporary file before publishing its name. A crash
// leaves at most an inert dot-prefixed orphan, never a half-written result.
func writeWindowsRelayProtectedResultFile(lease *windowsRelayHostOperationLease, path string,
	record windowsRelayProtectedResetResult, replace bool) error {
	if lease == nil || lease.file == 0 || !record.valid() || filepath.Dir(path) != lease.control {
		return errWindowsRelayProtectedReset
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == [16]byte{} {
		return errWindowsRelayProtectedReset
	}
	security, err := windows.SecurityDescriptorFromString("O:SYD:P(A;;GA;;;BA)(A;;GA;;;SY)(A;;GRGX;;;LS)")
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	temp := filepath.Join(lease.control, ".relay-reset-result-"+hex.EncodeToString(nonce[:])+".tmp")
	defer os.Remove(temp)
	attrs := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: security}
	handle, err := windows.CreateFile(wide(temp), windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL,
		0, &attrs, windows.CREATE_NEW, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_WRITE_THROUGH, 0)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	file := os.NewFile(uintptr(handle), temp)
	if !windowsRelayFloorControlSecurity(handle) {
		file.Close()
		return errWindowsRelayProtectedReset
	}
	raw, err := json.Marshal(record)
	if err != nil {
		file.Close()
		return errWindowsRelayProtectedReset
	}
	raw = append(raw, '\n')
	count, writeErr := file.Write(raw)
	if writeErr == nil && count == len(raw) {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil || count != len(raw) || windowsRelayCapacityFlushControl(lease) != nil {
		return errWindowsRelayProtectedReset
	}
	flags := uint32(windows.MOVEFILE_WRITE_THROUGH)
	if replace {
		flags |= windows.MOVEFILE_REPLACE_EXISTING
	}
	if windows.MoveFileEx(wide(temp), wide(path), flags) != nil || windowsRelayCapacityFlushControl(lease) != nil {
		return errWindowsRelayProtectedReset
	}
	stored, present, err := readWindowsRelayProtectedResetResult(path)
	if err != nil || !present || stored != record {
		return errWindowsRelayProtectedReset
	}
	return nil
}

// The caller has already proved a healthy Community-only process and holds
// operation.lock. This routine is idempotent across an archive/current crash.
func recordWindowsRelayProtectedResetResultHeld(ctx context.Context, lease *windowsRelayHostOperationLease,
	marker windowsRelayProtectedCommunityHandoff) error {
	if ctx == nil || ctx.Err() != nil || lease == nil || lease.file == 0 || !marker.valid() {
		return errWindowsRelayProtectedReset
	}
	currentPath := filepath.Join(lease.control, "relay-reset-result.json")
	archivePath := filepath.Join(lease.control, "relay-reset-result-"+marker.Operation+".json")
	current, found, err := readWindowsRelayProtectedResetResult(currentPath)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	archived, archivedFound, err := readWindowsRelayProtectedResetResult(archivePath)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	if archivedFound && (archived.Project != marker.Project || archived.RelayID != marker.RelayID ||
		archived.Generation != marker.Generation || archived.OperationID != marker.Operation) {
		return errWindowsRelayProtectedReset
	}
	result := archived
	if !archivedFound {
		if found && current.OperationID == marker.Operation {
			result = current
		} else {
			result = windowsRelayProtectedResetResult{Schema: 1, Project: marker.Project, RelayID: marker.RelayID,
				Generation: marker.Generation, OperationID: marker.Operation, RecordedAtMS: time.Now().UnixMilli()}
		}
	}
	if !result.valid() || result.Project != marker.Project || result.RelayID != marker.RelayID ||
		result.Generation != marker.Generation || result.OperationID != marker.Operation {
		return errWindowsRelayProtectedReset
	}
	if found && current.OperationID != marker.Operation {
		previousArchive := filepath.Join(lease.control, "relay-reset-result-"+current.OperationID+".json")
		previous, exists, err := readWindowsRelayProtectedResetResult(previousArchive)
		if err != nil || exists && previous != current {
			return errWindowsRelayProtectedReset
		}
		if !exists && writeWindowsRelayProtectedResultFile(lease, previousArchive, current, false) != nil {
			return errWindowsRelayProtectedReset
		}
	}
	if !archivedFound && writeWindowsRelayProtectedResultFile(lease, archivePath, result, false) != nil {
		return errWindowsRelayProtectedReset
	}
	if !found || current != result {
		if writeWindowsRelayProtectedResultFile(lease, currentPath, result, found) != nil {
			return errWindowsRelayProtectedReset
		}
	}
	return nil
}
