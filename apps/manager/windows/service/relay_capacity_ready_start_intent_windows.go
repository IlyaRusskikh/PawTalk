//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

const windowsRelayReadyStartRoot = "pawtalk-relay-capacity-ready-start"

// A protected, create-once marker consumes one exact RETIRED C head. A
// stopped successor may be started manually, but this loop cannot start it
// again after either a failed Start or a subsequent crash.
func writeWindowsRelayReadyStartIntent(lease *windowsRelayHostOperationLease,
	owner *windows.SID, identity windowsRelayCapacityIdentityRecord, retired map[string]any) error {
	if lease == nil || lease.file == 0 || owner == nil || !owner.IsValid() ||
		windowsRelayCapacityRecordString(retired, "phase") != "RETIRED" ||
		windowsRelayCapacityRecordString(retired, "project") != identity.Project ||
		windowsRelayCapacityRecordString(retired, "hostAuthorityID") != identity.HostAuthorityID ||
		windowsRelayCapacityRecordString(retired, "authorityEpoch") != identity.AuthorityEpoch {
		return errWindowsRelayCapacityReadyRetirement
	}
	digest := windowsRelayCapacityRecordString(retired, "recordDigest")
	if !windowsRelayCapacityRecordHex(digest, false) {
		return errWindowsRelayCapacityReadyRetirement
	}
	root, ok := windowsRelayCapacityProtectedRoot(lease.control, windowsRelayReadyStartRoot)
	if !ok {
		return errWindowsRelayCapacityReadyRetirement
	}
	if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		if windowsRelayCapacityCreateRoot(root, owner) != nil || windowsRelayCapacityFlushControl(lease) != nil {
			return errWindowsRelayCapacityReadyRetirement
		}
	} else if err != nil {
		return errWindowsRelayCapacityReadyRetirement
	}
	if handle, err := windowsRelayCapacityOpenProtected(root, owner, true, false); err != nil {
		return errWindowsRelayCapacityReadyRetirement
	} else {
		_ = windows.CloseHandle(handle)
	}
	path := filepath.Join(root, "retired-"+digest+".start")
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return errWindowsRelayCapacityReadyRetirement
	}
	record := map[string]string{
		"schemaVersion": "1", "project": identity.Project,
		"hostAuthorityID": identity.HostAuthorityID, "authorityEpoch": identity.AuthorityEpoch,
		"retiredDigest": digest,
	}
	raw, err := json.Marshal(record)
	if err != nil || windowsRelayCapacityCreateProtected(path, owner, raw) != nil ||
		windowsRelayCapacityFlushRoot(root, owner) != nil {
		return errWindowsRelayCapacityReadyRetirement
	}
	return nil
}
