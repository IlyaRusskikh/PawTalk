//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"path/filepath"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

const windowsRelayRestartFConfirmRequestDomain = "pawtalk/relay-capacity/windows-restart-f-confirm-request/v1"
const windowsRelayRestartFConfirmResponseDomain = "pawtalk/relay-capacity/windows-restart-f-confirm-response/v1"

type windowsRelayRestartFConfirmRequest struct {
	Operation         string `json:"operation"`
	Nonce             string `json:"nonce"`
	ObservationNonce  string `json:"observationNonce"`
	RuntimeInstanceID string `json:"runtimeInstanceID"`
	RenewOperationID  string `json:"renewOperationID"`
	IntentDigest      string `json:"intentDigest"`
	RestartFRevision  string `json:"restartFRevision"`
	RestartFHead      string `json:"restartFHead"`
	MAC               string `json:"mac"`
}

func (request windowsRelayRestartFConfirmRequest) fields() []string {
	return []string{request.Operation, request.Nonce, request.ObservationNonce,
		request.RuntimeInstanceID, request.RenewOperationID, request.IntentDigest,
		request.RestartFRevision, request.RestartFHead}
}

type windowsRelayRestartFConfirmResponse struct {
	Operation           string `json:"operation"`
	Nonce               string `json:"nonce"`
	ObservationNonce    string `json:"observationNonce"`
	RuntimeInstanceID   string `json:"runtimeInstanceID"`
	IntentDigest        string `json:"intentDigest"`
	RestartClosedDigest string `json:"restartClosedDigest"`
	Phase               string `json:"phase"`
	MAC                 string `json:"mac"`
}

func (response windowsRelayRestartFConfirmResponse) fields() []string {
	return []string{response.Operation, response.Nonce, response.ObservationNonce,
		response.RuntimeInstanceID, response.IntentDigest, response.RestartClosedDigest, response.Phase}
}

func (owner *windowsRelayResidentOwner) handleWindowsRelayNativeRestartFConfirm(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, raw []byte, live func() bool,
	hostOwner *windows.SID) ([]byte, error) {
	if owner == nil || active == nil || ctx == nil || ctx.Err() != nil || live == nil || !live() ||
		hostOwner == nil || !hostOwner.IsValid() || len(raw) > windowsRelayFrameLimit ||
		rejectDuplicateJSON(raw) != nil {
		return nil, errWindowsRelayCapacityRestartF
	}
	var request windowsRelayRestartFConfirmRequest
	if json.Unmarshal(raw, &request) != nil || request.Operation != "capacity-restart-f-confirm" ||
		!windowsRelayCapacityRecordHex(request.Nonce, false) ||
		!windowsRelayCapacityRecordHex(request.ObservationNonce, false) ||
		!windowsRelayCapacityRecordHex(request.RenewOperationID, false) ||
		!windowsRelayCapacityRecordHex(request.IntentDigest, false) ||
		!windowsRelayCapacityRecordHex(request.RestartFHead, false) ||
		!validWindowsRelayCapacityDecimal(request.RestartFRevision) {
		return nil, errWindowsRelayCapacityRestartF
	}
	canonical, _ := json.Marshal(request)
	if !bytes.Equal(raw, canonical) {
		return nil, errWindowsRelayCapacityRestartF
	}
	observed, err := windowsRelayRestartReadObservation(active, request.ObservationNonce)
	if err != nil {
		return nil, err
	}
	defer clear(observed.secret[:])
	want, err := windowsRelayHostFrameMAC(observed.secret, windowsRelayRestartFConfirmRequestDomain, request.fields())
	claimed, decodeErr := hex.DecodeString(request.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(want, claimed) ||
		request.RuntimeInstanceID != observed.runtime ||
		request.RestartFRevision != observed.snapshot.f.revision ||
		request.RestartFHead != observed.snapshot.f.digest ||
		request.RenewOperationID != observed.snapshot.f.operation ||
		owner.communityCurrent.Load() != active || !observed.current(active) {
		return nil, errWindowsRelayCapacityRestartF
	}
	epoch, err := windowsRelayCapacityPinnedProcessEpoch(active)
	if err != nil {
		return nil, errWindowsRelayCapacityRestartF
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsRelayCapacityRestartF
	}
	defer lease.close()
	control := filepath.Join(owner.root, "var", "lib", "pawtalk-manager")
	identity, err := openWindowsRelayCapacityHostIdentity(control, observed.binding.Project, hostOwner)
	if err != nil {
		return nil, errWindowsRelayCapacityRestartF
	}
	schema, err := openWindowsRelayCapacitySchemaJournal(identity, hostOwner)
	if err != nil {
		return nil, errWindowsRelayCapacityRestartF
	}
	if phase, _, readErr := schema.read(); readErr != nil || phase != "SCHEMA_CONFIRMED" {
		return nil, errWindowsRelayCapacityRestartF
	}
	policy, err := openWindowsRelayCapacityPolicyJournal(control, hostOwner)
	if err != nil {
		return nil, errWindowsRelayCapacityRestartF
	}
	defer clear(policy.key[:])
	state, revision, err := policy.storageState()
	if err != nil || state != "READY" || revision == 0 {
		return nil, errWindowsRelayCapacityRestartF
	}
	journal, err := openWindowsRelayCapacityCommandJournal(control, identity, hostOwner)
	if err != nil {
		return nil, errWindowsRelayCapacityRestartF
	}
	defer clear(journal.key[:])
	records, err := journal.readLocked()
	if err != nil || len(records) < 3 {
		return nil, errWindowsRelayCapacityRestartF
	}
	last := records[len(records)-1]
	intent := last
	alreadyClosed := windowsRelayCapacityRecordString(last, "phase") == "RESTART_CLOSED"
	if alreadyClosed {
		intent = records[len(records)-2]
	}
	if windowsRelayCapacityRecordString(intent, "phase") != "RESTART_F_INTENT" ||
		windowsRelayCapacityRecordString(intent, "recordDigest") != request.IntentDigest ||
		windowsRelayCapacityRecordString(intent, "renewOperationID") != request.RenewOperationID ||
		windowsRelayCapacityRecordString(intent, "restartRuntimeInstanceID") != observed.runtime ||
		windowsRelayCapacityRecordString(intent, "restartSessionNonce") != observed.sessionNonce ||
		!windowsRelayCapacityRestartEpochMatches(intent, epoch) ||
		windowsRelayCapacityRecordString(intent, "observedServerRevision") != observed.snapshot.cRevision ||
		windowsRelayCapacityRecordString(intent, "observedServerDigest") != observed.snapshot.cDigest ||
		windowsRelayCapacityRecordString(intent, "restartServerSDigest") != observed.sDigest ||
		windowsRelayCapacityRecordString(intent, "restartBrokerBudgetDigest") != observed.budgetDigest ||
		request.RestartFRevision != windowsRelayCapacityNextFRevision(windowsRelayCapacityRecordString(intent, "restartSourceFRevision")) ||
		request.RestartFHead == windowsRelayCapacityRecordString(intent, "restartSourceFHead") ||
		!observed.snapshot.matchesStoredCommand(intent["command"].(map[string]any),
			observed.snapshot.cRevision, observed.snapshot.cDigest) {
		return nil, errWindowsRelayCapacityRestartF
	}
	retired := records[len(records)-2]
	if alreadyClosed {
		retired = records[len(records)-3]
	}
	if windowsRelayCapacityRecordString(retired, "phase") != "RETIRED" ||
		!windowsRelayCapacityOldEpochExited(retired) {
		return nil, errWindowsRelayCapacityRestartF
	}
	policies, err := policy.read("policy")
	if err != nil || len(policies) != int(revision) {
		return nil, errWindowsRelayCapacityRestartF
	}
	selected, err := windowsRelayCapacityDecodeRecord(policies[len(policies)-1])
	if err != nil {
		return nil, errWindowsRelayCapacityRestartF
	}
	operatorPlan, ok := selected["operatorPlan"].(map[string]any)
	if !ok || windowsRelayCapacityRecordString(operatorPlan, "brokerBudgetDigest") != observed.budgetDigest {
		return nil, errWindowsRelayCapacityRestartF
	}
	heads, err := policy.read("head")
	if err != nil || len(heads) != int(revision) {
		return nil, errWindowsRelayCapacityRestartF
	}
	head, err := windowsRelayCapacityDecodeRecord(heads[len(heads)-1])
	if err != nil {
		return nil, errWindowsRelayCapacityRestartF
	}
	projection, err := windowsRelayCapacityProjection(selected, head, policy.key)
	if err != nil || !windowsRelayCapacityMatchesProjection(observed.snapshot.s, projection) {
		return nil, errWindowsRelayCapacityRestartF
	}
	currentF := make(map[string]any)
	for key, value := range intent["command"].(map[string]any) {
		currentF[key] = value
	}
	currentF["hostAuthorityHead"] = observed.snapshot.f.digest
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, errWindowsRelayCapacityRestartF
	}
	defer windows.CloseServiceHandle(scm)
	name := serviceName("server", owner.root)
	handle, err := windows.OpenService(scm, wide(name), windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return nil, errWindowsRelayCapacityRestartF
	}
	service := &mgr.Service{Name: name, Handle: handle}
	defer service.Close()
	stillCurrent := func() bool {
		actual, epochErr := windowsRelayCapacityPinnedProcessEpoch(active)
		return epochErr == nil && actual["serverPID"] == epoch["serverPID"] &&
			actual["serverCreatedFiletime"] == epoch["serverCreatedFiletime"] &&
			owner.communityCurrent.Load() == active && active.live() && live() && ctx.Err() == nil &&
			observed.current(active) && windowsRelayCapacityOldEpochExited(retired) &&
			verifyWindowsRelayCapacityReadySCM(service, executable(), owner.root, active.process.wrapperPID) &&
			windowsRelayCapacityCommandCurrentF(owner.root, control, observed.binding.Project, currentF)
	}
	if !stillCurrent() {
		return nil, errWindowsRelayCapacityRestartF
	}
	closed, err := journal.appendRestartClosedLocked(lease, request.IntentDigest, observed.snapshot.f, stillCurrent)
	if err != nil {
		return nil, errWindowsRelayCapacityRestartF
	}
	response := windowsRelayRestartFConfirmResponse{Operation: "capacity-restart-f-confirmed",
		Nonce: request.Nonce, ObservationNonce: request.ObservationNonce,
		RuntimeInstanceID: observed.runtime, IntentDigest: request.IntentDigest,
		RestartClosedDigest: windowsRelayCapacityRecordString(closed, "recordDigest"), Phase: "RESTART_CLOSED"}
	mac, err := windowsRelayHostFrameMAC(observed.secret, windowsRelayRestartFConfirmResponseDomain, response.fields())
	if err != nil {
		return nil, errWindowsRelayCapacityRestartF
	}
	response.MAC = hex.EncodeToString(mac)
	return json.Marshal(response)
}
