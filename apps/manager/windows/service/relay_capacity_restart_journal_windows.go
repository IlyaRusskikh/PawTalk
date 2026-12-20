//go:build windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"strconv"
)

// One exact successor F write is pinned before the successor receives a
// permit. RETIRED is the durable proof that the predecessor no longer owns
// resources; this record is still a closed state and grants no Relay OPEN.
func (j *windowsRelayCapacityCommandJournal) appendRestartFIntentLocked(
	lease *windowsRelayHostOperationLease, runtime, session string,
	sourceF windowsRelaySchemaObservation, serverSDigest, budgetDigest string,
	epoch map[string]string, verified func() bool,
) (map[string]any, error) {
	if j == nil || lease == nil || lease.file == 0 || lease.control != j.control ||
		!windowsRelayCapacityRecordHex(runtime, false) || !windowsRelayCapacityRecordHex(session, false) ||
		!validWindowsRelayCapacityDecimal(sourceF.revision) ||
		!windowsRelayCapacityRecordHex(sourceF.operation, false) ||
		!windowsRelayCapacityRecordHex(sourceF.digest, false) ||
		!windowsRelayCapacityRecordHex(serverSDigest, false) ||
		!windowsRelayCapacityRecordHex(budgetDigest, false) || len(epoch) != 4 || verified == nil {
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
	if windowsRelayCapacityRecordString(last, "phase") == "RESTART_F_INTENT" {
		if windowsRelayCapacityRecordString(last, "restartRuntimeInstanceID") != runtime ||
			windowsRelayCapacityRecordString(last, "restartSessionNonce") != session ||
			windowsRelayCapacityRecordString(last, "restartSourceFRevision") != sourceF.revision ||
			windowsRelayCapacityRecordString(last, "restartSourceFOperation") != sourceF.operation ||
			windowsRelayCapacityRecordString(last, "restartSourceFHead") != sourceF.digest ||
			windowsRelayCapacityRecordString(last, "restartServerSDigest") != serverSDigest ||
			windowsRelayCapacityRecordString(last, "restartBrokerBudgetDigest") != budgetDigest ||
			!windowsRelayCapacityRestartEpochMatches(last, epoch) || !verified() {
			return nil, errWindowsRelayCapacityCommandJournal
		}
		return last, nil
	}
	if windowsRelayCapacityRecordString(last, "phase") != "RETIRED" || !verified() {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	var operation [32]byte
	if _, err := rand.Read(operation[:]); err != nil || operation == [32]byte{} {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	record := map[string]any{
		"schemaVersion": "3", "project": j.identity.Project,
		"hostAuthorityID": j.identity.HostAuthorityID, "authorityEpoch": j.identity.AuthorityEpoch,
		"phase": "RESTART_F_INTENT", "command": last["command"], "commandDigest": last["commandDigest"],
		"previousRecordDigest":     last["recordDigest"],
		"observedServerRevision":   last["observedServerRevision"],
		"observedServerDigest":     last["observedServerDigest"],
		"restartRuntimeInstanceID": runtime, "restartSessionNonce": session,
		"restartSourceFRevision": sourceF.revision, "restartSourceFOperation": sourceF.operation,
		"restartSourceFHead": sourceF.digest, "restartServerSDigest": serverSDigest,
		"restartBrokerBudgetDigest": budgetDigest, "renewOperationID": hex.EncodeToString(operation[:]),
		"restartServerPID":             epoch["serverPID"],
		"restartServerCreatedFiletime": epoch["serverCreatedFiletime"],
		"restartServerServiceSID":      epoch["serverServiceSID"],
		"restartServerImageSHA256":     epoch["serverImageSHA256"],
	}
	record["recordDigest"] = windowsRelayCapacityCommandRecordDigest(record)
	if !verified() {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	return j.appendPreparedCommandRecordLocked(lease, records, record)
}

func windowsRelayCapacityRestartEpochMatches(record map[string]any, epoch map[string]string) bool {
	return windowsRelayCapacityRecordString(record, "restartServerPID") == epoch["serverPID"] &&
		windowsRelayCapacityRecordString(record, "restartServerCreatedFiletime") == epoch["serverCreatedFiletime"] &&
		windowsRelayCapacityRecordString(record, "restartServerServiceSID") == epoch["serverServiceSID"] &&
		windowsRelayCapacityRecordString(record, "restartServerImageSHA256") == epoch["serverImageSHA256"]
}

// A successor F write closes the renewal permit only when the protected Host
// F and signed Server S/C still agree. Resource transfer has a later gate.
func (j *windowsRelayCapacityCommandJournal) appendRestartClosedLocked(
	lease *windowsRelayHostOperationLease, intentDigest string,
	restartF windowsRelaySchemaObservation, verified func() bool,
) (map[string]any, error) {
	if j == nil || lease == nil || lease.file == 0 || lease.control != j.control ||
		!windowsRelayCapacityRecordHex(intentDigest, false) ||
		!validWindowsRelayCapacityDecimal(restartF.revision) ||
		!windowsRelayCapacityRecordHex(restartF.operation, false) ||
		!windowsRelayCapacityRecordHex(restartF.digest, false) || verified == nil {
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
	if windowsRelayCapacityRecordString(last, "phase") == "RESTART_CLOSED" {
		if windowsRelayCapacityRecordString(last, "restartIntentDigest") != intentDigest ||
			windowsRelayCapacityRecordString(last, "restartFRevision") != restartF.revision ||
			windowsRelayCapacityRecordString(last, "restartFOperation") != restartF.operation ||
			windowsRelayCapacityRecordString(last, "restartFHead") != restartF.digest || !verified() {
			return nil, errWindowsRelayCapacityCommandJournal
		}
		return last, nil
	}
	if windowsRelayCapacityRecordString(last, "phase") != "RESTART_F_INTENT" ||
		windowsRelayCapacityRecordString(last, "recordDigest") != intentDigest || !verified() {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	prior, ok := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(last, "restartSourceFRevision"), true)
	next, valid := windowsRelayCapacityRecordDecimal(restartF.revision, true)
	if !ok || !valid || next != prior+1 ||
		restartF.operation != windowsRelayCapacityRecordString(last, "renewOperationID") ||
		restartF.digest == windowsRelayCapacityRecordString(last, "restartSourceFHead") {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	record := map[string]any{
		"schemaVersion": "2", "project": j.identity.Project,
		"hostAuthorityID": j.identity.HostAuthorityID, "authorityEpoch": j.identity.AuthorityEpoch,
		"phase": "RESTART_CLOSED", "command": last["command"], "commandDigest": last["commandDigest"],
		"previousRecordDigest":     last["recordDigest"],
		"observedServerRevision":   last["observedServerRevision"],
		"observedServerDigest":     last["observedServerDigest"],
		"restartRuntimeInstanceID": last["restartRuntimeInstanceID"],
		"restartSessionNonce":      last["restartSessionNonce"],
		"restartFRevision":         restartF.revision, "restartFOperation": restartF.operation,
		"restartFHead":                 restartF.digest,
		"restartServerSDigest":         last["restartServerSDigest"],
		"restartBrokerBudgetDigest":    last["restartBrokerBudgetDigest"],
		"restartIntentDigest":          intentDigest,
		"restartServerPID":             last["restartServerPID"],
		"restartServerCreatedFiletime": last["restartServerCreatedFiletime"],
		"restartServerServiceSID":      last["restartServerServiceSID"],
		"restartServerImageSHA256":     last["restartServerImageSHA256"],
	}
	record["recordDigest"] = windowsRelayCapacityCommandRecordDigest(record)
	if !verified() {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	return j.appendPreparedCommandRecordLocked(lease, records, record)
}

func windowsRelayCapacityNextFRevision(revision string) string {
	value, ok := windowsRelayCapacityRecordDecimal(revision, true)
	if !ok || value >= 1<<53-1 {
		return ""
	}
	return strconv.FormatUint(value+1, 10)
}
