//go:build windows

package main

import (
	"bytes"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// The first activation's rebound is write-once and names the first runtime.
// A successor instead derives its scope from the protected retirement and
// restart chain. The caller holds operation.lock throughout this check.
func windowsRelayCapacitySuccessorScopeRecords(records []map[string]any,
	runtime, sessionNonce string, epoch map[string]string,
	f windowsRelaySchemaObservation) (map[string]any, bool) {
	if len(records) < 9 || !windowsRelayCapacityRecordHex(runtime, false) ||
		!windowsRelayCapacityRecordHex(sessionNonce, false) || f.state != "POPULATED" ||
		!validWindowsRelayCapacityDecimal(f.revision) ||
		!windowsRelayCapacityRecordHex(f.operation, false) ||
		!windowsRelayCapacityRecordHex(f.digest, false) {
		return nil, false
	}
	lastPhase := windowsRelayCapacityRecordString(records[len(records)-1], "phase")
	switch lastPhase {
	case "RESTART_CLOSED", "DRAIN_INTENT", "DRAINED", "POLICY_COMMITTED", "OPEN_INTENT", "OPEN_CONFIRMED":
	default:
		return nil, false
	}
	for i := len(records) - 1; i >= 8; i-- {
		closed := records[i]
		if windowsRelayCapacityRecordString(closed, "phase") != "RESTART_CLOSED" {
			continue
		}
		intent, retired, retireIntent := records[i-1], records[i-2], records[i-3]
		if windowsRelayCapacityRecordString(intent, "phase") != "RESTART_F_INTENT" ||
			windowsRelayCapacityRecordString(retired, "phase") != "RETIRED" ||
			windowsRelayCapacityRecordString(retireIntent, "phase") != "RETIRE_INTENT" ||
			windowsRelayCapacityRecordString(closed, "restartIntentDigest") !=
				windowsRelayCapacityRecordString(intent, "recordDigest") ||
			windowsRelayCapacityRecordString(intent, "previousRecordDigest") !=
				windowsRelayCapacityRecordString(retired, "recordDigest") ||
			windowsRelayCapacityRecordString(retired, "previousRecordDigest") !=
				windowsRelayCapacityRecordString(retireIntent, "recordDigest") ||
			windowsRelayCapacityRecordString(closed, "restartRuntimeInstanceID") != runtime ||
			windowsRelayCapacityRecordString(intent, "restartRuntimeInstanceID") != runtime ||
			windowsRelayCapacityRecordString(closed, "restartSessionNonce") != sessionNonce ||
			windowsRelayCapacityRecordString(intent, "restartSessionNonce") != sessionNonce ||
			!windowsRelayCapacityRestartEpochMatches(closed, epoch) ||
			!windowsRelayCapacityRestartEpochMatches(intent, epoch) ||
			!windowsRelayCapacityRestartEpochDifferent(retired, epoch) ||
			windowsRelayCapacityRecordString(closed, "restartFRevision") != f.revision ||
			windowsRelayCapacityRecordString(closed, "restartFOperation") != f.operation ||
			windowsRelayCapacityRecordString(closed, "restartFHead") != f.digest ||
			windowsRelayCapacityRecordString(intent, "renewOperationID") != f.operation ||
			windowsRelayCapacityRecordString(closed, "previousRecordDigest") !=
				windowsRelayCapacityRecordString(intent, "recordDigest") {
			return nil, false
		}
		prior, priorOK := windowsRelayCapacityRecordDecimal(
			windowsRelayCapacityRecordString(intent, "restartSourceFRevision"), true)
		current, currentOK := windowsRelayCapacityRecordDecimal(f.revision, true)
		if !priorOK || !currentOK || current != prior+1 ||
			windowsRelayCapacityRecordString(intent, "restartSourceFHead") == f.digest ||
			windowsRelayCapacityRecordString(intent, "restartSourceFOperation") == f.operation {
			return nil, false
		}
		for _, next := range records[i+1:] {
			if windowsRelayCapacityRecordString(next, "restartRuntimeInstanceID") != "" &&
				windowsRelayCapacityRecordString(next, "restartRuntimeInstanceID") != runtime {
				return nil, false
			}
			command, ok := next["command"].(map[string]any)
			if !ok || windowsRelayCapacityRecordString(command, "runtimeInstanceID") != runtime ||
				windowsRelayCapacityRecordString(command, "hostAuthorityHead") != f.digest {
				return nil, false
			}
		}
		return closed, true
	}
	return nil, false
}

func windowsRelayCapacitySuccessorScopeLocked(lease *windowsRelayHostOperationLease,
	root string, hostOwner *windows.SID,
	binding windowsRelayWorkerBinding, runtime, artifactSHA string,
	active *windowsRelayPinnedCommunitySession, session *windowsRelayCommunityAuthoritySession) bool {
	if lease == nil || lease.file == 0 || hostOwner == nil || !hostOwner.IsValid() || active == nil || session == nil ||
		active.session != session || !active.plan.native || !active.live() ||
		active.plan.binding != binding || active.process == nil ||
		windowsRelayInstalledArtifactDigest(active.plan.imageSHA256) != artifactSHA {
		return false
	}
	session.mu.Lock()
	issued := session.issued && session.genesis == "" && session.capacityNonce == "" &&
		session.binding == binding && session.runtimeID == runtime && session.secret != [32]byte{}
	secret := session.secret
	raw := bytes.Clone(session.capacityObserved)
	sequence, seenAt := session.capacitySequence, session.capacitySeenAt
	session.mu.Unlock()
	defer clear(secret[:])
	if !issued || time.Since(seenAt) < 0 || time.Since(seenAt) > 5*time.Second ||
		!windowsRelaySameSignedCapacityObservation(session, sequence, raw) {
		return false
	}
	snapshot := session.populatedSnapshot.Load()
	if snapshot == nil || snapshot.sequence != sequence || snapshot.seenAt != seenAt ||
		snapshot.f.state != "POPULATED" || session.populatedSnapshot.Load() != snapshot {
		return false
	}
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	if lease.control != control {
		return false
	}
	identity, err := openWindowsRelayCapacityHostIdentity(control, binding.Project, hostOwner)
	if err != nil {
		return false
	}
	schema, err := openWindowsRelayCapacitySchemaJournal(identity, hostOwner)
	if err != nil {
		return false
	}
	phase, schemaRecord, err := schema.read()
	if err != nil || phase != "SCHEMA_CONFIRMED" || schemaRecord == nil ||
		schemaRecord.Project != binding.Project || schemaRecord.RelayID != binding.RelayID ||
		schemaRecord.Generation != binding.Generation ||
		schemaRecord.HostAuthorityID != identity.record.HostAuthorityID ||
		schemaRecord.AuthorityEpoch != identity.record.AuthorityEpoch {
		return false
	}
	journal, err := openWindowsRelayCapacityCommandJournal(control, identity, hostOwner)
	if err != nil {
		return false
	}
	defer clear(journal.key[:])
	records, err := journal.readLocked()
	if err != nil {
		return false
	}
	epoch, err := windowsRelayCapacityPinnedProcessEpoch(active)
	if err != nil {
		return false
	}
	sessionNonce := windowsRelayCapacityPinnedSessionNonce(runtime, secret)
	closed, ok := windowsRelayCapacitySuccessorScopeRecords(records, runtime, sessionNonce,
		epoch, snapshot.f)
	closedIndex := findWindowsRelayCapacityRecord(records, windowsRelayCapacityRecordString(closed, "recordDigest"))
	if !ok || closedIndex < 2 || !windowsRelayCapacityOldEpochExited(records[closedIndex-2]) ||
		!windowsRelayCapacitySuccessorCurrentF(root, control, binding.Project,
			binding.RelayID, binding.Generation, snapshot.f) {
		return false
	}
	selected, err := readWindowsRelayCapacitySelectedPlan(control, hostOwner,
		binding.RelayID, binding.Generation)
	if err != nil || !windowsRelayCapacitySuccessorResourcesClaimed(
		lease, hostOwner, active, closed, windowsRelayFreshPopulatedObservation{active, snapshot},
		selected, sessionNonce) {
		return false
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(scm)
	name := serviceName("server", root)
	handle, err := windows.OpenService(scm, wide(name), windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	service := &mgr.Service{Name: name, Handle: handle}
	defer service.Close()
	return verifyWindowsRelayCapacityReadySCM(service, executable(), root, active.process.wrapperPID) &&
		windowsRelaySameSignedCapacityObservation(session, sequence, raw) &&
		session.populatedSnapshot.Load() == snapshot && time.Since(seenAt) <= 5*time.Second
}

// After a confirmed successor OPEN, a later F mutation makes its command
// stale. The ordinary successor scope correctly rejects that old F, but the
// same pinned Server still needs an authenticated IDLE to drain and keep
// polling for the next command. This scope authorizes only that IDLE reply.
func windowsRelayCapacityStaleConfirmedPollScopeLocked(lease *windowsRelayHostOperationLease,
	root string, hostOwner *windows.SID, binding windowsRelayWorkerBinding,
	runtime, artifactSHA string, active *windowsRelayPinnedCommunitySession,
	session *windowsRelayCommunityAuthoritySession) bool {
	if lease == nil || hostOwner == nil || active == nil || session == nil ||
		active.session != session || !active.plan.native || !active.live() ||
		active.plan.binding != binding || active.process == nil ||
		windowsRelayInstalledArtifactDigest(active.plan.imageSHA256) != artifactSHA ||
		lease.control != filepath.Join(root, "var", "lib", "pawtalk-manager") {
		return false
	}
	session.mu.Lock()
	issued := session.issued && session.genesis == "" && session.capacityNonce == "" &&
		session.binding == binding && session.runtimeID == runtime && session.secret != [32]byte{}
	raw := bytes.Clone(session.capacityObserved)
	sequence, seenAt := session.capacitySequence, session.capacitySeenAt
	session.mu.Unlock()
	if !issued || time.Since(seenAt) < 0 || time.Since(seenAt) > 5*time.Second ||
		!windowsRelaySameSignedCapacityObservation(session, sequence, raw) {
		return false
	}
	snapshot := session.populatedSnapshot.Load()
	if snapshot == nil || snapshot.sequence != sequence || snapshot.seenAt != seenAt ||
		snapshot.f.state != "POPULATED" || session.populatedSnapshot.Load() != snapshot ||
		!windowsRelayCapacitySuccessorCurrentF(root, lease.control, binding.Project,
			binding.RelayID, binding.Generation, snapshot.f) {
		return false
	}
	identity, err := openWindowsRelayCapacityHostIdentity(lease.control, binding.Project, hostOwner)
	if err != nil {
		return false
	}
	journal, err := openWindowsRelayCapacityCommandJournal(lease.control, identity, hostOwner)
	if err != nil {
		return false
	}
	defer clear(journal.key[:])
	records, err := journal.readLocked()
	if err != nil || len(records) == 0 {
		return false
	}
	last := records[len(records)-1]
	command, ok := last["command"].(map[string]any)
	epoch, epochErr := windowsRelayCapacityPinnedProcessEpoch(active)
	if !ok || epochErr != nil || windowsRelayCapacityRecordString(last, "phase") != "OPEN_CONFIRMED" ||
		windowsRelayCapacityRecordString(last, "schemaVersion") != "2" ||
		windowsRelayCapacityRecordString(command, "runtimeInstanceID") != runtime ||
		windowsRelayCapacityRecordString(command, "desiredState") != "OPEN" ||
		windowsRelayCapacityRecordString(command, "hostAuthorityHead") == snapshot.f.digest ||
		windowsRelayCapacityRecordString(command, "commandRevision") != snapshot.cRevision ||
		windowsRelayCapacityRecordString(last, "commandDigest") != snapshot.cDigest {
		return false
	}
	for _, field := range []string{"serverPID", "serverCreatedFiletime", "serverServiceSID", "serverImageSHA256"} {
		if windowsRelayCapacityRecordString(last, field) != epoch[field] {
			return false
		}
	}
	return active.live() && session.populatedSnapshot.Load() == snapshot &&
		time.Since(seenAt) <= 5*time.Second &&
		windowsRelaySameSignedCapacityObservation(session, sequence, raw)
}

// A live F advance follows a confirmed OPEN from this same installed Server.
// The authenticated Host journal can then carry a new DRAIN/OPEN command under
// the new F. This scope only lets that exact process poll the descriptor; the
// Server separately proves F, policy, S/C, resources and owner before OPEN.
func windowsRelayCapacityLiveRefreshPollScopeLocked(lease *windowsRelayHostOperationLease,
	root string, hostOwner *windows.SID, binding windowsRelayWorkerBinding,
	runtime, artifactSHA string, active *windowsRelayPinnedCommunitySession,
	session *windowsRelayCommunityAuthoritySession) bool {
	if lease == nil || hostOwner == nil || active == nil || session == nil ||
		active.session != session || !active.plan.native || !active.live() ||
		active.plan.binding != binding || active.process == nil ||
		windowsRelayInstalledArtifactDigest(active.plan.imageSHA256) != artifactSHA ||
		lease.control != filepath.Join(root, "var", "lib", "pawtalk-manager") {
		return false
	}
	session.mu.Lock()
	issued := session.issued && session.genesis == "" && session.capacityNonce == "" &&
		session.binding == binding && session.runtimeID == runtime && session.secret != [32]byte{}
	raw := bytes.Clone(session.capacityObserved)
	sequence, seenAt := session.capacitySequence, session.capacitySeenAt
	session.mu.Unlock()
	if !issued || time.Since(seenAt) < 0 || time.Since(seenAt) > 5*time.Second ||
		!windowsRelaySameSignedCapacityObservation(session, sequence, raw) {
		return false
	}
	snapshot := session.populatedSnapshot.Load()
	if snapshot == nil || snapshot.sequence != sequence || snapshot.seenAt != seenAt ||
		snapshot.f.state != "POPULATED" || session.populatedSnapshot.Load() != snapshot ||
		!windowsRelayCapacitySuccessorCurrentF(root, lease.control, binding.Project,
			binding.RelayID, binding.Generation, snapshot.f) {
		return false
	}
	identity, err := openWindowsRelayCapacityHostIdentity(lease.control, binding.Project, hostOwner)
	if err != nil {
		return false
	}
	journal, err := openWindowsRelayCapacityCommandJournal(lease.control, identity, hostOwner)
	if err != nil {
		return false
	}
	defer clear(journal.key[:])
	records, err := journal.readLocked()
	if err != nil || len(records) < 2 {
		return false
	}
	last := records[len(records)-1]
	phase := windowsRelayCapacityRecordString(last, "phase")
	switch phase {
	case "DRAIN_INTENT", "DRAINED", "POLICY_COMMITTED", "OPEN_INTENT", "OPEN_CONFIRMED":
	default:
		return false
	}
	command, ok := last["command"].(map[string]any)
	if !ok || windowsRelayCapacityRecordString(command, "runtimeInstanceID") != runtime ||
		windowsRelayCapacityRecordString(command, "relayID") != binding.RelayID ||
		windowsRelayCapacityRecordString(command, "relayGeneration") != binding.Generation ||
		windowsRelayCapacityRecordString(command, "hostAuthorityHead") != snapshot.f.digest {
		return false
	}
	epoch, err := windowsRelayCapacityPinnedProcessEpoch(active)
	if err != nil {
		return false
	}
	for index := len(records) - 2; index >= 0; index-- {
		previous := records[index]
		if windowsRelayCapacityRecordString(previous, "phase") != "OPEN_CONFIRMED" {
			continue
		}
		prior, ok := previous["command"].(map[string]any)
		if !ok || windowsRelayCapacityRecordString(previous, "schemaVersion") != "2" ||
			windowsRelayCapacityRecordString(prior, "runtimeInstanceID") != runtime ||
			windowsRelayCapacityRecordString(prior, "hostAuthorityHead") == snapshot.f.digest {
			return false
		}
		priorRevision, priorOK := windowsRelayCapacityRecordDecimal(
			windowsRelayCapacityRecordString(prior, "commandRevision"), true)
		currentRevision, currentOK := windowsRelayCapacityRecordDecimal(
			windowsRelayCapacityRecordString(command, "commandRevision"), true)
		priorPolicy, priorPolicyOK := windowsRelayCapacityRecordDecimal(
			windowsRelayCapacityRecordString(prior, "capacityRevision"), true)
		currentPolicy, currentPolicyOK := windowsRelayCapacityRecordDecimal(
			windowsRelayCapacityRecordString(command, "capacityRevision"), true)
		suffix := records[index+1:]
		phases := []string{"DRAIN_INTENT", "DRAINED", "POLICY_COMMITTED", "OPEN_INTENT", "OPEN_CONFIRMED"}
		if !priorOK || !currentOK || !priorPolicyOK || !currentPolicyOK ||
			priorRevision > windowsRelayHostMaxSafeInteger-2 ||
			currentPolicy != priorPolicy+1 || len(suffix) == 0 || len(suffix) > len(phases) ||
			(len(suffix) <= 3 && currentRevision != priorRevision+1) ||
			(len(suffix) > 3 && currentRevision != priorRevision+2) {
			return false
		}
		for position, record := range suffix {
			if windowsRelayCapacityRecordString(record, "phase") != phases[position] {
				return false
			}
		}
		for _, field := range []string{"serverPID", "serverCreatedFiletime", "serverServiceSID", "serverImageSHA256"} {
			if windowsRelayCapacityRecordString(previous, field) != epoch[field] {
				return false
			}
		}
		return active.live() && session.populatedSnapshot.Load() == snapshot &&
			time.Since(seenAt) <= 5*time.Second &&
			windowsRelaySameSignedCapacityObservation(session, sequence, raw)
	}
	return false
}

func findWindowsRelayCapacityRecord(records []map[string]any, digest string) int {
	for i := len(records) - 1; i >= 0; i-- {
		if windowsRelayCapacityRecordString(records[i], "recordDigest") == digest {
			return i
		}
	}
	return -1
}
