//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

var errWindowsRelayCapacityRestartF = errors.New("Windows Relay successor F permit is unavailable")

const windowsRelayRestartFRequestDomain = "pawtalk/relay-capacity/windows-restart-f-request/v1"
const windowsRelayRestartFResponseDomain = "pawtalk/relay-capacity/windows-restart-f-response/v1"
const windowsRelayRestartServerSDomain = "pawtalk/relay-capacity/restart-server-s/v1"

type windowsRelayRestartFRequest struct {
	Operation          string `json:"operation"`
	Nonce              string `json:"nonce"`
	ObservationNonce   string `json:"observationNonce"`
	RuntimeInstanceID  string `json:"runtimeInstanceID"`
	SourceFRevision    string `json:"sourceFRevision"`
	SourceFOperation   string `json:"sourceFOperation"`
	SourceFHead        string `json:"sourceFHead"`
	SourceCRevision    string `json:"sourceCRevision"`
	SourceCDigest      string `json:"sourceCDigest"`
	SourceSDigest      string `json:"sourceSDigest"`
	BrokerBudgetDigest string `json:"brokerBudgetDigest"`
	MAC                string `json:"mac"`
}

func (request windowsRelayRestartFRequest) fields() []string {
	return []string{request.Operation, request.Nonce, request.ObservationNonce,
		request.RuntimeInstanceID, request.SourceFRevision, request.SourceFOperation,
		request.SourceFHead, request.SourceCRevision, request.SourceCDigest,
		request.SourceSDigest, request.BrokerBudgetDigest}
}

type windowsRelayRestartFResponse struct {
	Operation                string `json:"operation"`
	Nonce                    string `json:"nonce"`
	ObservationNonce         string `json:"observationNonce"`
	RuntimeInstanceID        string `json:"runtimeInstanceID"`
	Phase                    string `json:"phase"`
	RenewOperationID         string `json:"renewOperationID"`
	IntentDigest             string `json:"intentDigest"`
	PredecessorRetiredDigest string `json:"predecessorRetiredDigest"`
	MAC                      string `json:"mac"`
}

func (response windowsRelayRestartFResponse) fields() []string {
	return []string{response.Operation, response.Nonce, response.ObservationNonce,
		response.RuntimeInstanceID, response.Phase, response.RenewOperationID,
		response.IntentDigest, response.PredecessorRetiredDigest}
}

type windowsRelayRestartObservation struct {
	runtime, sessionNonce string
	binding               windowsRelayWorkerBinding
	secret                [32]byte
	raw                   []byte
	sequence              uint64
	snapshot              *windowsRelayCapacityPopulatedSnapshot
	sDigest, budgetDigest string
}

func windowsRelayRestartReadObservation(active *windowsRelayPinnedCommunitySession,
	observationNonce string) (*windowsRelayRestartObservation, error) {
	if active == nil || active.session == nil || !active.plan.native || !active.live() {
		return nil, errWindowsRelayCapacityRestartF
	}
	session := active.session
	session.mu.Lock()
	issued := session.issued && session.genesis == "" && session.capacityNonce == "" &&
		session.capacityObservedNonce == observationNonce
	runtime, binding, secret := session.runtimeID, session.binding, session.secret
	raw := bytes.Clone(session.capacityObserved)
	sequence, seenAt := session.capacitySequence, session.capacitySeenAt
	if issued {
		session.capacityObservedNonce = ""
	}
	session.mu.Unlock()
	if !issued || secret == [32]byte{} || !windowsRelayCapacityRecordHex(observationNonce, false) ||
		time.Since(seenAt) < 0 || time.Since(seenAt) > 5*time.Second {
		clear(secret[:])
		return nil, errWindowsRelayCapacityRestartF
	}
	snapshot := windowsRelayCapacityParsePopulatedSnapshot(raw, binding, sequence, seenAt)
	var observation struct {
		WireVersion   string          `json:"wireVersion"`
		BrokerBudgets json.RawMessage `json:"brokerBudgets"`
	}
	if snapshot == nil || json.Unmarshal(raw, &observation) != nil || observation.WireVersion != "3" ||
		!validWindowsRelayCapacityBrokerBudgets(observation.BrokerBudgets) {
		clear(secret[:])
		return nil, errWindowsRelayCapacityRestartF
	}
	var budgets map[string]any
	if json.Unmarshal(observation.BrokerBudgets, &budgets) != nil ||
		windowsRelayCapacityRecordString(budgets, "state") != "PINNED" {
		clear(secret[:])
		return nil, errWindowsRelayCapacityRestartF
	}
	serverS, _ := json.Marshal(snapshot.s)
	broker, _ := json.Marshal(budgets)
	result := &windowsRelayRestartObservation{runtime: runtime, binding: binding, secret: secret,
		raw: raw, sequence: sequence, snapshot: snapshot,
		sDigest:      windowsRelayCapacityRecordDigest(windowsRelayRestartServerSDomain, serverS),
		budgetDigest: windowsRelayCapacityRecordDigest("pawtalk/relay-capacity/broker-budget/v1", broker)}
	result.sessionNonce = windowsRelayCapacityPinnedSessionNonce(runtime, secret)
	return result, nil
}

func (observed *windowsRelayRestartObservation) current(active *windowsRelayPinnedCommunitySession) bool {
	return observed != nil && active != nil && active.live() &&
		windowsRelaySameSignedCapacityObservation(active.session, observed.sequence, observed.raw) &&
		observed.snapshot != nil && time.Since(observed.snapshot.seenAt) <= 5*time.Second
}

func (owner *windowsRelayResidentOwner) handleWindowsRelayNativeRestartF(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, raw []byte, live func() bool,
	hostOwner *windows.SID) ([]byte, error) {
	if owner != nil {
		owner.capacityRestartFStage.Store(1)
	}
	if owner == nil || active == nil || ctx == nil || ctx.Err() != nil || live == nil || !live() ||
		hostOwner == nil || !hostOwner.IsValid() || len(raw) > windowsRelayFrameLimit ||
		rejectDuplicateJSON(raw) != nil {
		return nil, errWindowsRelayCapacityRestartF
	}
	var request windowsRelayRestartFRequest
	if json.Unmarshal(raw, &request) != nil || request.Operation != "capacity-restart-f" ||
		!windowsRelayCapacityRecordHex(request.Nonce, false) ||
		!windowsRelayCapacityRecordHex(request.ObservationNonce, false) ||
		!windowsRelayCapacityRecordHex(request.SourceFOperation, false) ||
		!windowsRelayCapacityRecordHex(request.SourceFHead, false) ||
		!windowsRelayCapacityRecordHex(request.SourceCDigest, false) ||
		!windowsRelayCapacityRecordHex(request.SourceSDigest, false) ||
		!windowsRelayCapacityRecordHex(request.BrokerBudgetDigest, false) {
		return nil, errWindowsRelayCapacityRestartF
	}
	canonical, _ := json.Marshal(request)
	if !bytes.Equal(raw, canonical) {
		return nil, errWindowsRelayCapacityRestartF
	}
	owner.capacityRestartFStage.Store(2)
	observed, err := windowsRelayRestartReadObservation(active, request.ObservationNonce)
	if err != nil {
		return nil, err
	}
	defer clear(observed.secret[:])
	want, err := windowsRelayHostFrameMAC(observed.secret, windowsRelayRestartFRequestDomain, request.fields())
	claimed, decodeErr := hex.DecodeString(request.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(want, claimed) ||
		request.RuntimeInstanceID != observed.runtime ||
		request.SourceFRevision != observed.snapshot.f.revision ||
		request.SourceFOperation != observed.snapshot.f.operation ||
		request.SourceFHead != observed.snapshot.f.digest ||
		request.SourceCRevision != observed.snapshot.cRevision ||
		request.SourceCDigest != observed.snapshot.cDigest ||
		request.SourceSDigest != observed.sDigest ||
		request.BrokerBudgetDigest != observed.budgetDigest ||
		owner.communityCurrent.Load() != active || !observed.current(active) {
		return nil, errWindowsRelayCapacityRestartF
	}
	owner.capacityRestartFStage.Store(3)
	epoch, err := windowsRelayCapacityPinnedProcessEpoch(active)
	if err != nil {
		return nil, errWindowsRelayCapacityRestartF
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsRelayCapacityRestartF
	}
	defer lease.close()
	owner.capacityRestartFStage.Store(4)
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
	if err != nil || len(records) < 2 {
		return nil, errWindowsRelayCapacityRestartF
	}
	owner.capacityRestartFStage.Store(5)
	last := records[len(records)-1]
	retired := last
	if windowsRelayCapacityRecordString(last, "phase") == "RESTART_F_INTENT" {
		retired = records[len(records)-2]
	}
	if windowsRelayCapacityRecordString(retired, "phase") != "RETIRED" ||
		!windowsRelayCapacityOldEpochExited(retired) ||
		!windowsRelayCapacityRestartEpochDifferent(retired, epoch) ||
		windowsRelayCapacityRecordString(retired, "observedServerRevision") != request.SourceCRevision ||
		windowsRelayCapacityRecordString(retired, "observedServerDigest") != request.SourceCDigest ||
		!observed.snapshot.matchesStoredCommand(retired["command"].(map[string]any),
			request.SourceCRevision, request.SourceCDigest) ||
		!journal.policyMatches(retired["command"].(map[string]any)) {
		return nil, errWindowsRelayCapacityRestartF
	}
	owner.capacityRestartFStage.Store(6)
	policies, err := policy.read("policy")
	if err != nil || len(policies) != int(revision) {
		return nil, errWindowsRelayCapacityRestartF
	}
	selected, err := windowsRelayCapacityDecodeRecord(policies[len(policies)-1])
	if err != nil {
		return nil, errWindowsRelayCapacityRestartF
	}
	operatorPlan, ok := selected["operatorPlan"].(map[string]any)
	if !ok || windowsRelayCapacityRecordString(operatorPlan, "brokerBudgetDigest") != request.BrokerBudgetDigest {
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
	owner.capacityRestartFStage.Store(7)
	currentF := make(map[string]any)
	for key, value := range retired["command"].(map[string]any) {
		currentF[key] = value
	}
	currentF["hostAuthorityHead"] = observed.snapshot.f.digest
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, errWindowsRelayCapacityRestartF
	}
	defer windows.CloseServiceHandle(scm)
	serviceName := serviceName("server", owner.root)
	handle, err := windows.OpenService(scm, wide(serviceName), windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return nil, errWindowsRelayCapacityRestartF
	}
	service := &mgr.Service{Name: serviceName, Handle: handle}
	defer service.Close()
	stillCurrent := func() bool {
		actual, epochErr := windowsRelayCapacityPinnedProcessEpoch(active)
		return epochErr == nil && actual["serverPID"] == epoch["serverPID"] &&
			actual["serverCreatedFiletime"] == epoch["serverCreatedFiletime"] &&
			owner.communityCurrent.Load() == active && active.live() && live() && ctx.Err() == nil &&
			observed.current(active) &&
			verifyWindowsRelayCapacityReadySCM(service, executable(), owner.root, active.process.wrapperPID) &&
			windowsRelayCapacityOldEpochExited(retired) &&
			windowsRelayCapacityCommandCurrentF(owner.root, control, observed.binding.Project, currentF)
	}
	if !stillCurrent() {
		return nil, errWindowsRelayCapacityRestartF
	}
	owner.capacityRestartFStage.Store(8)
	intent, err := journal.appendRestartFIntentLocked(lease, observed.runtime, observed.sessionNonce,
		observed.snapshot.f, observed.sDigest, observed.budgetDigest, epoch, stillCurrent)
	if err != nil {
		return nil, errWindowsRelayCapacityRestartF
	}
	owner.capacityRestartFStage.Store(9)
	response := windowsRelayRestartFResponse{Operation: "capacity-restart-f-result",
		Nonce: request.Nonce, ObservationNonce: request.ObservationNonce,
		RuntimeInstanceID: observed.runtime, Phase: "RESTART_F_INTENT",
		RenewOperationID:         windowsRelayCapacityRecordString(intent, "renewOperationID"),
		IntentDigest:             windowsRelayCapacityRecordString(intent, "recordDigest"),
		PredecessorRetiredDigest: windowsRelayCapacityRecordString(retired, "recordDigest")}
	mac, err := windowsRelayHostFrameMAC(observed.secret, windowsRelayRestartFResponseDomain, response.fields())
	if err != nil {
		return nil, errWindowsRelayCapacityRestartF
	}
	response.MAC = hex.EncodeToString(mac)
	return json.Marshal(response)
}
