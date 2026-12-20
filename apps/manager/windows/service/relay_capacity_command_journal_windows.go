//go:build windows

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// Host C is an independent high-water journal. A valid entry describes an
// attempted transition; it does not authorize opening the Relay.
var errWindowsRelayCapacityCommandJournal = errors.New("Windows Relay capacity command journal is unavailable")

const (
	windowsRelayCapacityCommandRoot         = "pawtalk-relay-capacity-command"
	windowsRelayCapacityCommandKey          = "relay-capacity-command.key"
	windowsRelayCapacityCommandFile         = "relay-capacity-command.journal"
	windowsRelayCapacityCommandVirgin       = "relay-capacity-command.virgin"
	windowsRelayCapacityCommandDomain       = "pawtalk/relay-capacity/command/v1"
	windowsRelayCapacityCommandRecordDomain = "pawtalk/relay-capacity/command-record/v1"
)

var windowsRelayCapacityCommandFields = []string{"wireVersion", "commandRevision", "operationID",
	"desiredState", "hostAuthorityID", "authorityEpoch", "hostAuthorityHead", "relayID",
	"relayGeneration", "capacityRevision", "policyDigest", "runtimeInstanceID", "sessionNonce"}
var windowsRelayCapacityCommandRecordFields = []string{"schemaVersion", "project", "hostAuthorityID",
	"authorityEpoch", "phase", "command", "commandDigest", "previousRecordDigest",
	"recordDigest", "observedServerRevision", "observedServerDigest"}
var windowsRelayCapacityOpenEpochFields = append(append([]string(nil), windowsRelayCapacityCommandRecordFields...),
	"serverPID", "serverCreatedFiletime", "serverServiceSID", "serverImageSHA256")
var windowsRelayCapacityRestartIntentFields = append(append([]string(nil), windowsRelayCapacityCommandRecordFields...),
	"restartRuntimeInstanceID", "restartSessionNonce", "restartSourceFRevision", "restartSourceFOperation",
	"restartSourceFHead", "restartServerSDigest", "restartBrokerBudgetDigest", "renewOperationID",
	"restartServerPID", "restartServerCreatedFiletime", "restartServerServiceSID", "restartServerImageSHA256")
var windowsRelayCapacityRestartClosedFields = append(append([]string(nil), windowsRelayCapacityCommandRecordFields...),
	"restartRuntimeInstanceID", "restartSessionNonce", "restartFRevision", "restartFOperation",
	"restartFHead", "restartServerSDigest", "restartBrokerBudgetDigest", "restartIntentDigest",
	"restartServerPID", "restartServerCreatedFiletime", "restartServerServiceSID", "restartServerImageSHA256")

type windowsRelayCapacityCommandJournal struct {
	control  string
	root     string
	owner    *windows.SID
	identity windowsRelayCapacityIdentityRecord
	key      [32]byte
}

func windowsRelayCapacityCommandBytes(command map[string]any) ([]byte, error) {
	if !windowsRelayCapacityExactFields(command, windowsRelayCapacityCommandFields) ||
		windowsRelayCapacityRecordString(command, "wireVersion") != "1" ||
		(windowsRelayCapacityRecordString(command, "desiredState") != "DRAIN" &&
			windowsRelayCapacityRecordString(command, "desiredState") != "OPEN") {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	if _, ok := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(command, "commandRevision"), true); !ok {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	if _, ok := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(command, "capacityRevision"), true); !ok {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	for _, name := range windowsRelayCapacityCommandFields {
		if name == "wireVersion" || name == "desiredState" || name == "commandRevision" || name == "capacityRevision" {
			continue
		}
		if !windowsRelayCapacityRecordHex(windowsRelayCapacityRecordString(command, name), false) {
			return nil, errWindowsRelayCapacityCommandJournal
		}
	}
	raw, err := json.Marshal(command)
	if err != nil || len(raw) > 4096 {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	return raw, nil
}

func windowsRelayCapacityCommandDigest(command map[string]any) (string, error) {
	raw, err := windowsRelayCapacityCommandBytes(command)
	if err != nil {
		return "", err
	}
	return windowsRelayCapacityRecordDigest(windowsRelayCapacityCommandDomain, raw), nil
}

func windowsRelayCapacityCommandRecordDigest(record map[string]any) string {
	payload, _ := windowsRelayCapacityRecordPayload(record, "recordDigest")
	return windowsRelayCapacityRecordDigest(windowsRelayCapacityCommandRecordDomain, payload)
}

func windowsRelayCapacityCommandRecordValid(record map[string]any, identity windowsRelayCapacityIdentityRecord,
	previous string) bool {
	phase := windowsRelayCapacityRecordString(record, "phase")
	schema := windowsRelayCapacityRecordString(record, "schemaVersion")
	fields := windowsRelayCapacityCommandRecordFields
	if (phase == "OPEN_CONFIRMED" || phase == "RETIRE_INTENT" || phase == "RETIRED") && schema == "2" {
		fields = windowsRelayCapacityOpenEpochFields
	} else if phase == "RESTART_F_INTENT" && schema == "3" {
		fields = windowsRelayCapacityRestartIntentFields
	} else if phase == "RESTART_CLOSED" && schema == "2" {
		fields = windowsRelayCapacityRestartClosedFields
	}
	if !windowsRelayCapacityExactFields(record, fields) ||
		(schema != "1" && schema != "2" && schema != "3") ||
		((phase == "OPEN_CONFIRMED" || phase == "RETIRE_INTENT" || phase == "RETIRED" || phase == "RESTART_CLOSED") != (schema == "2")) ||
		(phase == "RESTART_F_INTENT") != (schema == "3") ||
		windowsRelayCapacityRecordString(record, "project") != identity.Project ||
		windowsRelayCapacityRecordString(record, "hostAuthorityID") != identity.HostAuthorityID ||
		windowsRelayCapacityRecordString(record, "authorityEpoch") != identity.AuthorityEpoch ||
		windowsRelayCapacityRecordString(record, "previousRecordDigest") != previous ||
		!windowsRelayCapacityRecordHex(windowsRelayCapacityRecordString(record, "recordDigest"), false) ||
		!windowsRelayCapacityRecordHex(windowsRelayCapacityRecordString(record, "commandDigest"), false) ||
		!windowsRelayCapacityRecordHex(windowsRelayCapacityRecordString(record, "observedServerDigest"), true) {
		return false
	}
	if _, ok := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(record, "observedServerRevision"), false); !ok {
		return false
	}
	if (phase == "OPEN_CONFIRMED" || phase == "RETIRE_INTENT" || phase == "RETIRED") && schema == "2" {
		pid, pidOK := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(record, "serverPID"), true)
		created := windowsRelayCapacityRecordString(record, "serverCreatedFiletime")
		if !pidOK || pid > 1<<32-1 || len(created) != 16 ||
			!windowsRelayLaunchHex(created, 16) || created == "0000000000000000" ||
			!windowsRelayCapacityRecordHex(windowsRelayCapacityRecordString(record, "serverImageSHA256"), false) ||
			windowsRelayCapacityRecordString(record, "serverServiceSID") == "" {
			return false
		}
	}
	if phase == "RESTART_F_INTENT" || phase == "RESTART_CLOSED" {
		for _, field := range []string{"restartRuntimeInstanceID", "restartSessionNonce", "restartServerSDigest", "restartBrokerBudgetDigest"} {
			if !windowsRelayCapacityRecordHex(windowsRelayCapacityRecordString(record, field), false) {
				return false
			}
		}
		pid, pidOK := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(record, "restartServerPID"), true)
		created := windowsRelayCapacityRecordString(record, "restartServerCreatedFiletime")
		if !pidOK || pid > 1<<32-1 || len(created) != 16 ||
			!windowsRelayLaunchHex(created, 16) || created == "0000000000000000" ||
			!windowsRelayCapacityRecordHex(windowsRelayCapacityRecordString(record, "restartServerImageSHA256"), false) ||
			windowsRelayCapacityRecordString(record, "restartServerServiceSID") == "" {
			return false
		}
		if phase == "RESTART_F_INTENT" {
			if _, ok := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(record, "restartSourceFRevision"), true); !ok {
				return false
			}
			for _, field := range []string{"restartSourceFOperation", "restartSourceFHead", "renewOperationID"} {
				if !windowsRelayCapacityRecordHex(windowsRelayCapacityRecordString(record, field), false) {
					return false
				}
			}
		} else {
			if _, ok := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(record, "restartFRevision"), true); !ok {
				return false
			}
			for _, field := range []string{"restartFOperation", "restartFHead", "restartIntentDigest"} {
				if !windowsRelayCapacityRecordHex(windowsRelayCapacityRecordString(record, field), false) {
					return false
				}
			}
		}
	}
	command, ok := record["command"].(map[string]any)
	if !ok || windowsRelayCapacityRecordString(command, "hostAuthorityID") != identity.HostAuthorityID ||
		windowsRelayCapacityRecordString(command, "authorityEpoch") != identity.AuthorityEpoch {
		return false
	}
	digest, err := windowsRelayCapacityCommandDigest(command)
	return err == nil && digest == windowsRelayCapacityRecordString(record, "commandDigest") &&
		windowsRelayCapacityCommandRecordDigest(record) == windowsRelayCapacityRecordString(record, "recordDigest")
}

func windowsRelayCapacityCommandTransition(records []map[string]any, record map[string]any) bool {
	phase := windowsRelayCapacityRecordString(record, "phase")
	command := record["command"].(map[string]any)
	if len(records) == 0 {
		return phase == "DRAIN_INTENT" && windowsRelayCapacityRecordString(command, "desiredState") == "DRAIN" &&
			windowsRelayCapacityRecordString(command, "commandRevision") == "1" &&
			windowsRelayCapacityRecordString(record, "observedServerRevision") == "0" &&
			windowsRelayCapacityRecordString(record, "observedServerDigest") == windowsRelayCapacityZeroDigest
	}
	last := records[len(records)-1]
	priorCommand := last["command"].(map[string]any)
	for _, name := range []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration"} {
		if command[name] != priorCommand[name] {
			return false
		}
	}
	currentRevision, _ := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(command, "commandRevision"), true)
	priorRevision, _ := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(priorCommand, "commandRevision"), true)
	switch phase {
	case "RESTART_F_INTENT":
		if windowsRelayCapacityRecordString(last, "phase") != "RETIRED" ||
			!windowsRelayCapacitySameCommand(command, priorCommand) ||
			windowsRelayCapacityRecordString(record, "observedServerRevision") != windowsRelayCapacityRecordString(last, "observedServerRevision") ||
			windowsRelayCapacityRecordString(record, "observedServerDigest") != windowsRelayCapacityRecordString(last, "observedServerDigest") ||
			windowsRelayCapacityRecordString(record, "restartRuntimeInstanceID") == windowsRelayCapacityRecordString(command, "runtimeInstanceID") ||
			windowsRelayCapacityRecordString(record, "restartSessionNonce") == windowsRelayCapacityRecordString(command, "sessionNonce") ||
			windowsRelayCapacityRecordString(record, "renewOperationID") == windowsRelayCapacityRecordString(record, "restartSourceFOperation") {
			return false
		}
		return windowsRelayCapacityRecordString(record, "restartServerPID") != windowsRelayCapacityRecordString(last, "serverPID") ||
			windowsRelayCapacityRecordString(record, "restartServerCreatedFiletime") != windowsRelayCapacityRecordString(last, "serverCreatedFiletime")
	case "RESTART_CLOSED":
		if windowsRelayCapacityRecordString(last, "phase") != "RESTART_F_INTENT" ||
			!windowsRelayCapacitySameCommand(command, priorCommand) ||
			windowsRelayCapacityRecordString(record, "observedServerRevision") != windowsRelayCapacityRecordString(last, "observedServerRevision") ||
			windowsRelayCapacityRecordString(record, "observedServerDigest") != windowsRelayCapacityRecordString(last, "observedServerDigest") ||
			windowsRelayCapacityRecordString(record, "restartIntentDigest") != windowsRelayCapacityRecordString(last, "recordDigest") ||
			windowsRelayCapacityRecordString(record, "restartRuntimeInstanceID") != windowsRelayCapacityRecordString(last, "restartRuntimeInstanceID") ||
			windowsRelayCapacityRecordString(record, "restartSessionNonce") != windowsRelayCapacityRecordString(last, "restartSessionNonce") ||
			windowsRelayCapacityRecordString(record, "restartFOperation") != windowsRelayCapacityRecordString(last, "renewOperationID") ||
			windowsRelayCapacityRecordString(record, "restartFHead") == windowsRelayCapacityRecordString(last, "restartSourceFHead") ||
			windowsRelayCapacityRecordString(record, "restartServerSDigest") != windowsRelayCapacityRecordString(last, "restartServerSDigest") ||
			windowsRelayCapacityRecordString(record, "restartBrokerBudgetDigest") != windowsRelayCapacityRecordString(last, "restartBrokerBudgetDigest") {
			return false
		}
		for _, field := range []string{"restartServerPID", "restartServerCreatedFiletime", "restartServerServiceSID", "restartServerImageSHA256"} {
			if record[field] != last[field] {
				return false
			}
		}
		fRevision, _ := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(record, "restartFRevision"), true)
		priorF, _ := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(last, "restartSourceFRevision"), true)
		return fRevision == priorF+1
	case "RETIRE_INTENT", "RETIRED":
		expected := "OPEN_CONFIRMED"
		if phase == "RETIRED" {
			expected = "RETIRE_INTENT"
		}
		if windowsRelayCapacityRecordString(last, "phase") != expected ||
			windowsRelayCapacityRecordString(last, "schemaVersion") != "2" ||
			!windowsRelayCapacitySameCommand(command, priorCommand) ||
			windowsRelayCapacityRecordString(record, "observedServerRevision") != windowsRelayCapacityRecordString(last, "observedServerRevision") ||
			windowsRelayCapacityRecordString(record, "observedServerDigest") != windowsRelayCapacityRecordString(last, "observedServerDigest") {
			return false
		}
		for _, field := range []string{"serverPID", "serverCreatedFiletime", "serverServiceSID", "serverImageSHA256"} {
			if record[field] != last[field] {
				return false
			}
		}
		return true
	case "DRAIN_INTENT":
		if windowsRelayCapacityRecordString(last, "phase") == "RESTART_CLOSED" {
			// The successor has renewed F but inherited the last committed P and C.
			// A new DRAIN must target only that exact process/session and F head;
			// it proposes the next P revision. The old OPEN command remains history.
			capacityRevision, capacityOK := windowsRelayCapacityRecordDecimal(
				windowsRelayCapacityRecordString(command, "capacityRevision"), true)
			priorCapacity, priorOK := windowsRelayCapacityRecordDecimal(
				windowsRelayCapacityRecordString(priorCommand, "capacityRevision"), true)
			if windowsRelayCapacityRecordString(command, "desiredState") != "DRAIN" ||
				currentRevision != priorRevision+1 || !capacityOK || !priorOK ||
				capacityRevision != priorCapacity+1 ||
				windowsRelayCapacityRecordString(command, "runtimeInstanceID") != windowsRelayCapacityRecordString(last, "restartRuntimeInstanceID") ||
				windowsRelayCapacityRecordString(command, "sessionNonce") != windowsRelayCapacityRecordString(last, "restartSessionNonce") ||
				windowsRelayCapacityRecordString(command, "hostAuthorityHead") != windowsRelayCapacityRecordString(last, "restartFHead") {
				return false
			}
			return windowsRelayCapacityRecordString(record, "observedServerRevision") ==
				windowsRelayCapacityRecordString(last, "observedServerRevision") &&
				windowsRelayCapacityRecordString(record, "observedServerDigest") ==
					windowsRelayCapacityRecordString(last, "observedServerDigest")
		}
		return windowsRelayCapacityRecordString(last, "phase") == "OPEN_CONFIRMED" &&
			windowsRelayCapacityRecordString(command, "desiredState") == "DRAIN" && currentRevision == priorRevision+1 &&
			windowsRelayCapacityRecordString(record, "observedServerRevision") == windowsRelayCapacityRecordString(priorCommand, "commandRevision") &&
			windowsRelayCapacityRecordString(record, "observedServerDigest") == windowsRelayCapacityRecordString(last, "commandDigest")
	case "OPEN_INTENT":
		if windowsRelayCapacityRecordString(last, "phase") != "POLICY_COMMITTED" ||
			windowsRelayCapacityRecordString(command, "desiredState") != "OPEN" || currentRevision != priorRevision+1 {
			return false
		}
		for _, name := range []string{"hostAuthorityID", "authorityEpoch", "hostAuthorityHead", "relayID",
			"relayGeneration", "capacityRevision", "policyDigest", "runtimeInstanceID", "sessionNonce"} {
			if command[name] != priorCommand[name] {
				return false
			}
		}
	case "DRAINED", "POLICY_COMMITTED", "OPEN_CONFIRMED":
		expected := map[string]string{"DRAINED": "DRAIN_INTENT", "POLICY_COMMITTED": "DRAINED",
			"OPEN_CONFIRMED": "OPEN_INTENT"}[phase]
		if windowsRelayCapacityRecordString(last, "phase") != expected || !windowsRelayCapacitySameCommand(command, priorCommand) {
			return false
		}
	default:
		return false // Restart and retirement require separately qualified process-epoch evidence.
	}
	if phase == "OPEN_CONFIRMED" {
		return windowsRelayCapacityRecordString(record, "observedServerRevision") == windowsRelayCapacityRecordString(command, "commandRevision") &&
			windowsRelayCapacityRecordString(record, "observedServerDigest") == windowsRelayCapacityRecordString(record, "commandDigest")
	}
	return windowsRelayCapacityRecordString(record, "observedServerRevision") == windowsRelayCapacityRecordString(last, "observedServerRevision") &&
		windowsRelayCapacityRecordString(record, "observedServerDigest") == windowsRelayCapacityRecordString(last, "observedServerDigest")
}

func windowsRelayCapacitySameCommand(a, b map[string]any) bool {
	for _, name := range windowsRelayCapacityCommandFields {
		if a[name] != b[name] {
			return false
		}
	}
	return true
}

func windowsRelayCapacityNewCommandID(record map[string]any, used map[string]struct{}) bool {
	phase := windowsRelayCapacityRecordString(record, "phase")
	if phase != "DRAIN_INTENT" && phase != "OPEN_INTENT" {
		return true
	}
	operation := windowsRelayCapacityRecordString(record["command"].(map[string]any), "operationID")
	if _, reused := used[operation]; reused {
		return false
	}
	used[operation] = struct{}{}
	return true
}

func (j *windowsRelayCapacityCommandJournal) policyMatches(command map[string]any) bool {
	return j.policyMatchesTracked(command, nil)
}

// The optional progress sink exposes only fixed stage numbers for installed
// recovery diagnostics. It never includes policy or Host authority contents.
func (j *windowsRelayCapacityCommandJournal) policyMatchesTracked(command map[string]any, progress func(uint32)) bool {
	mark := func(stage uint32) {
		if progress != nil {
			progress(stage)
		}
	}
	mark(4431)
	policy, err := openWindowsRelayCapacityPolicyJournal(j.control, j.owner)
	if err != nil {
		return false
	}
	defer clear(policy.key[:])
	mark(4432)
	state, revision, err := policy.storageState()
	claimed, ok := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(command, "capacityRevision"), true)
	if err != nil || state != "READY" || !ok || revision != claimed {
		return false
	}
	mark(4433)
	records, err := policy.read("policy")
	if err != nil || len(records) != int(revision) {
		return false
	}
	latest, err := windowsRelayCapacityDecodeRecord(records[len(records)-1])
	if err != nil {
		return false
	}
	if windowsRelayCapacityRecordString(latest, "policyDigest") != windowsRelayCapacityRecordString(command, "policyDigest") ||
		windowsRelayCapacityRecordString(latest, "relayID") != windowsRelayCapacityRecordString(command, "relayID") ||
		windowsRelayCapacityRecordString(latest, "relayGeneration") != windowsRelayCapacityRecordString(command, "relayGeneration") {
		return false
	}
	if windowsRelayCapacityRecordString(latest, "authorityAnchor") == windowsRelayCapacityRecordString(command, "hostAuthorityHead") {
		return true
	}
	// Later policy revisions can follow a legitimate F advance. This path
	// requires the protected A anchor and the independently verified Host F
	// lineage; a matching digest or Server observation alone is insufficient.
	mark(4434)
	anchors, err := policy.read("anchor")
	if err != nil || len(anchors) != int(revision) {
		return false
	}
	anchor, err := windowsRelayCapacityDecodeRecord(anchors[len(anchors)-1])
	if err != nil || windowsRelayCapacityVerifyAnchor(anchor, latest, policy.key) != nil ||
		windowsRelayCapacityRecordString(anchor, "anchorFHead") != windowsRelayCapacityRecordString(latest, "authorityAnchor") {
		return false
	}
	root := filepath.Dir(filepath.Dir(filepath.Dir(j.control)))
	if filepath.Join(root, "var", "lib", "pawtalk-manager") != j.control {
		return false
	}
	mark(4435)
	directory, err := openWindowsRelayFloorDirectoryReadOnly(j.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return false
	}
	defer directory.close()
	mark(4436)
	floor, err := directory.readHostVerifiedSnapshot(root)
	if err != nil {
		return false
	}
	mark(4437)
	current, err := windowsRelayCapacityProveFloorAncestor(floor, j.identity.Project,
		windowsRelayCapacityRecordString(command, "relayID"),
		windowsRelayCapacityRecordString(command, "relayGeneration"), anchor)
	minimum, valid := windowsRelayCapacityRecordDecimal(
		windowsRelayCapacityRecordString(latest, "minimumRelayCapacityProtocol"), true)
	return err == nil && valid && uint64(current.MinimumProtocol) >= minimum &&
		current.Authority.Committed.Digest == windowsRelayCapacityRecordString(command, "hostAuthorityHead")
}

func (j *windowsRelayCapacityCommandJournal) readLocked() ([]map[string]any, error) {
	if j == nil || j.key == [32]byte{} {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	raw, err := windowsRelayCapacityReadProtected(filepath.Join(j.root, windowsRelayCapacityCommandFile), j.owner,
		windowsRelayCapacityJournalMaxFile)
	if err != nil {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	frames, err := windowsRelayCapacityJournalScan(j.key, "command", raw)
	if err != nil {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	records := make([]map[string]any, 0, len(frames))
	used := make(map[string]struct{}, len(frames))
	previous := windowsRelayCapacityZeroDigest
	for _, frame := range frames {
		record, err := windowsRelayCapacityDecodeRecord(frame)
		if err != nil || !windowsRelayCapacityCommandRecordValid(record, j.identity, previous) ||
			!windowsRelayCapacityCommandTransition(records, record) ||
			!windowsRelayCapacityNewCommandID(record, used) {
			return nil, errWindowsRelayCapacityCommandJournal
		}
		records = append(records, record)
		previous = windowsRelayCapacityRecordString(record, "recordDigest")
	}
	marker := filepath.Join(filepath.Dir(j.control), windowsRelayCapacitySchemaRoot, windowsRelayCapacityCommandVirgin)
	_, markerErr := os.Lstat(marker)
	if len(records) == 0 && markerErr != nil ||
		markerErr != nil && !errors.Is(markerErr, os.ErrNotExist) ||
		len(records) > 1 && markerErr == nil {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	if markerErr == nil {
		virgin, err := windowsRelayCapacityReadProtected(marker, j.owner, 32)
		if err != nil || len(virgin) != 32 || bytes.Equal(virgin, make([]byte, 32)) {
			return nil, errWindowsRelayCapacityCommandJournal
		}
	}
	return records, nil
}

func openWindowsRelayCapacityCommandJournal(control string, identity *windowsRelayCapacityHostIdentity,
	owner *windows.SID) (*windowsRelayCapacityCommandJournal, error) {
	root, ok := windowsRelayCapacityProtectedRoot(control, windowsRelayCapacityCommandRoot)
	if !ok || identity == nil || identity.control != control || owner == nil || !owner.IsValid() {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	current, err := openWindowsRelayCapacityHostIdentity(control, identity.record.Project, owner)
	if err != nil || current.record != identity.record {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	handle, err := windowsRelayCapacityOpenProtected(root, owner, true, false)
	if err != nil {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	_ = windows.CloseHandle(handle)
	key, err := windowsRelayCapacityReadProtected(filepath.Join(root, windowsRelayCapacityCommandKey), owner, 32)
	if err != nil || len(key) != 32 {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	j := &windowsRelayCapacityCommandJournal{control: control, root: root, owner: owner, identity: identity.record}
	copy(j.key[:], key)
	clear(key)
	if _, err := j.readLocked(); err != nil {
		clear(j.key[:])
		return nil, err
	}
	return j, nil
}

// Initialize only after schema confirmation. A nonempty policy store without
// an existing C journal requires an explicit migration, never a new zero C.
func initializeWindowsRelayCapacityCommandJournal(lease *windowsRelayHostOperationLease,
	identity *windowsRelayCapacityHostIdentity, schema *windowsRelayCapacitySchemaJournal,
	policy *windowsRelayCapacityPolicyJournal, owner *windows.SID) (*windowsRelayCapacityCommandJournal, error) {
	if lease == nil || lease.file == 0 || identity == nil || schema == nil || policy == nil ||
		owner == nil || !owner.IsValid() || lease.control != identity.control || policy.control != lease.control ||
		schema.identity == nil || schema.identity.record != identity.record || schema.owner == nil ||
		schema.owner.String() != owner.String() || policy.owner == nil || policy.owner.String() != owner.String() {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	phase, _, err := schema.read()
	if err != nil || phase != "SCHEMA_CONFIRMED" {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	state, _, err := policy.storageState()
	if err != nil || state != "EMPTY" {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	marker := filepath.Join(schema.root, windowsRelayCapacityCommandVirgin)
	virgin, err := windowsRelayCapacityReadProtected(marker, owner, 32)
	if err != nil || len(virgin) != 32 {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	root, ok := windowsRelayCapacityProtectedRoot(lease.control, windowsRelayCapacityCommandRoot)
	if !ok {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	if err := windowsRelayCapacityCreateRoot(root, owner); err != nil {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	if err := windowsRelayCapacityFlushControl(lease); err != nil {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	defer clear(key[:])
	if err := windowsRelayCapacityCreateProtected(filepath.Join(root, windowsRelayCapacityCommandKey), owner, key[:]); err != nil {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	if err := windowsRelayCapacityCreateProtected(filepath.Join(root, windowsRelayCapacityCommandFile), owner, nil); err != nil {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	if err := windowsRelayCapacityFlushRoot(root, owner); err != nil {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	return openWindowsRelayCapacityCommandJournal(lease.control, identity, owner)
}

// Fresh C is checked outside operation.lock, then rechecked against the pinned
// live observation immediately before a durable append. No network wait belongs
// inside this method. The witness is consumed only for the first command.
func (j *windowsRelayCapacityCommandJournal) appendLocked(lease *windowsRelayHostOperationLease,
	phase string, command map[string]any, observedRevision, observedDigest string,
	verifiedServerC func(map[string]any, string, string) bool,
	verifiedTransition func(string, map[string]any) bool, epoch ...map[string]string) (map[string]any, error) {
	if j == nil || lease == nil || lease.file == 0 || lease.control != j.control {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	if (phase == "OPEN_CONFIRMED") != (len(epoch) == 1) {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	current, err := openWindowsRelayCapacityHostIdentity(j.control, j.identity.Project, j.owner)
	if err != nil || current.record != j.identity {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	if _, err := windowsRelayCapacityCommandBytes(command); err != nil {
		return nil, err
	}
	if _, ok := windowsRelayCapacityRecordDecimal(observedRevision, false); !ok ||
		!windowsRelayCapacityRecordHex(observedDigest, true) {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	if verifiedTransition == nil || !verifiedTransition(phase, command) {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	if (phase == "POLICY_COMMITTED" || phase == "OPEN_INTENT" || phase == "OPEN_CONFIRMED") &&
		!j.policyMatches(command) {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	records, err := j.readLocked()
	if err != nil {
		return nil, err
	}
	marker := filepath.Join(filepath.Dir(j.control), windowsRelayCapacitySchemaRoot, windowsRelayCapacityCommandVirgin)
	_, markerErr := os.Lstat(marker)
	if markerErr != nil && !errors.Is(markerErr, os.ErrNotExist) {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	if len(records) == 1 && markerErr == nil {
		// First frame reached disk but its independent witness was not yet
		// consumed. Retry only the exact original append, then finish it.
		first := records[0]
		if phase != "DRAIN_INTENT" || !windowsRelayCapacitySameCommand(command, first["command"].(map[string]any)) ||
			observedRevision != windowsRelayCapacityRecordString(first, "observedServerRevision") ||
			observedDigest != windowsRelayCapacityRecordString(first, "observedServerDigest") ||
			verifiedServerC == nil || !verifiedServerC(command, observedRevision, observedDigest) {
			return nil, errWindowsRelayCapacityCommandJournal
		}
		if err := os.Remove(marker); err != nil {
			return nil, errWindowsRelayCapacityCommandJournal
		}
		if err := windowsRelayCapacityFlushRoot(filepath.Dir(marker), j.owner); err != nil {
			return nil, errWindowsRelayCapacityCommandJournal
		}
		return first, nil
	}
	if len(records) != 0 && markerErr == nil {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	if phase == "DRAIN_INTENT" || phase == "OPEN_CONFIRMED" {
		if verifiedServerC == nil || !verifiedServerC(command, observedRevision, observedDigest) {
			return nil, errWindowsRelayCapacityCommandJournal
		}
	}
	previous := windowsRelayCapacityZeroDigest
	if len(records) != 0 {
		previous = windowsRelayCapacityRecordString(records[len(records)-1], "recordDigest")
	}
	commandDigest, _ := windowsRelayCapacityCommandDigest(command)
	record := map[string]any{"schemaVersion": "1", "project": j.identity.Project,
		"hostAuthorityID": j.identity.HostAuthorityID, "authorityEpoch": j.identity.AuthorityEpoch,
		"phase": phase, "command": command, "commandDigest": commandDigest,
		"previousRecordDigest": previous, "observedServerRevision": observedRevision,
		"observedServerDigest": observedDigest}
	if len(epoch) != 0 {
		if phase != "OPEN_CONFIRMED" || len(epoch) != 1 || len(epoch[0]) != 4 {
			return nil, errWindowsRelayCapacityCommandJournal
		}
		record["schemaVersion"] = "2"
		for _, field := range []string{"serverPID", "serverCreatedFiletime", "serverServiceSID", "serverImageSHA256"} {
			record[field] = epoch[0][field]
		}
	}
	record["recordDigest"] = windowsRelayCapacityCommandRecordDigest(record)
	used := make(map[string]struct{}, len(records))
	for _, prior := range records {
		windowsRelayCapacityNewCommandID(prior, used)
	}
	if !windowsRelayCapacityCommandRecordValid(record, j.identity, previous) ||
		!windowsRelayCapacityCommandTransition(records, record) ||
		!windowsRelayCapacityNewCommandID(record, used) {
		return nil, errWindowsRelayCapacityCommandJournal
	}
	raw, _ := json.Marshal(record)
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
	if len(records) == 0 {
		if err := os.Remove(marker); err != nil {
			return nil, errWindowsRelayCapacityCommandJournal
		}
		if err := windowsRelayCapacityFlushRoot(filepath.Dir(marker), j.owner); err != nil {
			return nil, errWindowsRelayCapacityCommandJournal
		}
	}
	return record, nil
}
