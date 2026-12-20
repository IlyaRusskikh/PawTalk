//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// Retirement only closes a previously confirmed, exact process epoch. The
// caller holds the Host operation lock and supplies a fresh SCM/process check.
// No Server observation after the predecessor has exited can create authority.
func (j *windowsRelayCapacityCommandJournal) appendRetirementLocked(
	lease *windowsRelayHostOperationLease, phase string,
	epoch map[string]string, verified func() bool,
) (map[string]any, error) {
	if j == nil || lease == nil || lease.file == 0 || lease.control != j.control ||
		(phase != "RETIRE_INTENT" && phase != "RETIRED") || len(epoch) != 4 || verified == nil {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	current, err := openWindowsRelayCapacityHostIdentity(j.control, j.identity.Project, j.owner)
	if err != nil || current.record != j.identity {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	records, err := j.readLocked()
	if err != nil || len(records) == 0 {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	last := records[len(records)-1]
	for _, field := range []string{"serverPID", "serverCreatedFiletime", "serverServiceSID", "serverImageSHA256"} {
		if windowsRelayCapacityRecordString(last, field) != epoch[field] {
			return nil, errWindowsRelayCapacityCommandJournal
		}
	}
	if windowsRelayCapacityRecordString(last, "phase") == phase {
		if !verified() {
			return nil, errWindowsRelayCapacityCommandJournal
		}
		return last, nil
	}
	predecessor := "OPEN_CONFIRMED"
	if phase == "RETIRED" {
		predecessor = "RETIRE_INTENT"
	}
	if windowsRelayCapacityRecordString(last, "phase") != predecessor ||
		windowsRelayCapacityRecordString(last, "schemaVersion") != "2" || !verified() {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	record := map[string]any{
		"schemaVersion": "2", "project": j.identity.Project,
		"hostAuthorityID": j.identity.HostAuthorityID, "authorityEpoch": j.identity.AuthorityEpoch,
		"phase": phase, "command": last["command"], "commandDigest": last["commandDigest"],
		"previousRecordDigest":   last["recordDigest"],
		"observedServerRevision": last["observedServerRevision"],
		"observedServerDigest":   last["observedServerDigest"],
	}
	for _, field := range []string{"serverPID", "serverCreatedFiletime", "serverServiceSID", "serverImageSHA256"} {
		record[field] = epoch[field]
	}
	record["recordDigest"] = windowsRelayCapacityCommandRecordDigest(record)
	if !verified() {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	return j.appendPreparedCommandRecordLocked(lease, records, record)
}

func (j *windowsRelayCapacityCommandJournal) appendPreparedCommandRecordLocked(
	lease *windowsRelayHostOperationLease, records []map[string]any, record map[string]any,
) (map[string]any, error) {
	if j == nil || lease == nil || lease.file == 0 || lease.control != j.control || len(records) == 0 ||
		!windowsRelayCapacityCommandRecordValid(record, j.identity,
			windowsRelayCapacityRecordString(records[len(records)-1], "recordDigest")) ||
		!windowsRelayCapacityCommandTransition(records, record) {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	var err error
	raw, err := json.Marshal(record)
	if err != nil {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	frame, err := windowsRelayCapacityJournalFrame(j.key, "command", raw)
	if err != nil {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	path := filepath.Join(j.root, windowsRelayCapacityCommandFile)
	handle, err := windowsRelayCapacityOpenProtected(path, j.owner, false, true)
	if err != nil {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	file := os.NewFile(uintptr(handle), path)
	if _, err = file.Seek(0, io.SeekEnd); err == nil {
		var written int
		written, err = file.Write(frame)
		if err == nil && written != len(frame) {
			err = io.ErrShortWrite
		}
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return nil, errors.Join(errWindowsRelayCapacityCommandJournal, err, closeErr)
	}
	return record, nil
}
