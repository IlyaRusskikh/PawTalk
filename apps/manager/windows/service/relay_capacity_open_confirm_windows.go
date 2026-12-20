//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/windows"
)

var errWindowsRelayCapacityOpenConfirm = errors.New("Windows Relay OPEN confirmation is unavailable")

const windowsRelayCapacityOpenConfirmRequestDomain = "pawtalk/relay-capacity/windows-open-confirm-request/v1"
const windowsRelayCapacityOpenConfirmResponseDomain = "pawtalk/relay-capacity/windows-open-confirm-response/v1"

type windowsRelayCapacityOpenConfirmRequest struct {
	Operation         string `json:"operation"`
	Nonce             string `json:"nonce"`
	ObservationNonce  string `json:"observationNonce"`
	RuntimeInstanceID string `json:"runtimeInstanceID"`
	CommandRevision   string `json:"commandRevision"`
	CommandDigest     string `json:"commandDigest"`
	OperationID       string `json:"operationID"`
	MAC               string `json:"mac"`
}

func windowsRelayCapacityOpenConfirmRequestFields(v windowsRelayCapacityOpenConfirmRequest) []string {
	return []string{v.Operation, v.Nonce, v.ObservationNonce, v.RuntimeInstanceID, v.CommandRevision, v.CommandDigest, v.OperationID}
}

type windowsRelayCapacityOpenConfirmResponse struct {
	Operation         string `json:"operation"`
	Nonce             string `json:"nonce"`
	ObservationNonce  string `json:"observationNonce"`
	RuntimeInstanceID string `json:"runtimeInstanceID"`
	CommandDigest     string `json:"commandDigest"`
	Phase             string `json:"phase"`
	MAC               string `json:"mac"`
}

func windowsRelayCapacityOpenConfirmResponseFields(v windowsRelayCapacityOpenConfirmResponse) []string {
	return []string{v.Operation, v.Nonce, v.ObservationNonce, v.RuntimeInstanceID, v.CommandDigest, v.Phase}
}

func windowsRelayCapacityPinnedProcessEpoch(active *windowsRelayPinnedCommunitySession) (map[string]string, error) {
	if active == nil || active.process == nil || !active.live() ||
		active.process.server == 0 || active.process.serverPID == 0 ||
		active.process.service == nil || active.plan.imageSHA256 == [32]byte{} {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(active.process.server, &created, &exited, &kernel, &user) != nil {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	ticks := uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)
	if ticks == 0 || !windowsRelayProcessAlive(active.process.server) {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	return map[string]string{"serverPID": strconv.FormatUint(uint64(active.process.serverPID), 10),
		"serverCreatedFiletime": fmt.Sprintf("%016x", ticks),
		"serverServiceSID":      active.process.service.String(),
		"serverImageSHA256":     hex.EncodeToString(active.plan.imageSHA256[:])}, nil
}

// Confirm only the already committed first OPEN command in the same pinned
// process. A Host response is emitted after the durable C append.
func (owner *windowsRelayResidentOwner) handleWindowsRelayNativeOpenConfirm(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, raw []byte, live func() bool,
	hostOwner *windows.SID, artifactSHA string) ([]byte, error) {
	if owner == nil || active == nil || active.session == nil || ctx == nil || ctx.Err() != nil ||
		live == nil || !live() || hostOwner == nil || len(raw) > windowsRelayFrameLimit ||
		rejectDuplicateJSON(raw) != nil {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	var req windowsRelayCapacityOpenConfirmRequest
	if json.Unmarshal(raw, &req) != nil || req.Operation != "capacity-open-confirm" ||
		!windowsRelayCapacityRecordHex(req.Nonce, false) ||
		!windowsRelayCapacityRecordHex(req.ObservationNonce, false) ||
		!windowsRelayCapacityRecordHex(req.CommandDigest, false) ||
		!windowsRelayCapacityRecordHex(req.OperationID, false) ||
		!windowsRelayCapacityRecordHex(req.MAC, false) {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	canonical, _ := json.Marshal(req)
	if !bytes.Equal(canonical, raw) {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	session := active.session
	session.mu.Lock()
	runtime, binding, secret := session.runtimeID, session.binding, session.secret
	issued := session.issued && session.genesis == "" && session.capacityNonce == "" &&
		session.capacityObservedNonce == req.ObservationNonce
	observed := bytes.Clone(session.capacityObserved)
	sequence, seenAt := session.capacitySequence, session.capacitySeenAt
	if issued {
		session.capacityObservedNonce = ""
	}
	session.mu.Unlock()
	defer clear(secret[:])
	if !issued || req.RuntimeInstanceID != runtime || secret == [32]byte{} ||
		owner.communityCurrent.Load() != active || !active.live() ||
		time.Since(seenAt) < 0 || time.Since(seenAt) > 5*time.Second {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	want, err := windowsRelayHostFrameMAC(secret, windowsRelayCapacityOpenConfirmRequestDomain,
		windowsRelayCapacityOpenConfirmRequestFields(req))
	claimed, decodeErr := hex.DecodeString(req.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(want, claimed) {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	snapshot := windowsRelayCapacityParsePopulatedSnapshot(observed, binding, sequence, seenAt)
	if snapshot == nil || req.CommandRevision != "2" {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	epoch, err := windowsRelayCapacityPinnedProcessEpoch(active)
	if err != nil {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	defer lease.close()
	if _, _, phase, ok := readWindowsRelayCapacitySchemaScope(owner.root, hostOwner, binding,
		runtime, artifactSHA); !ok || phase != "SCHEMA_CONFIRMED" {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	control := filepath.Join(owner.root, "var", "lib", "pawtalk-manager")
	identity, err := openWindowsRelayCapacityHostIdentity(control, binding.Project, hostOwner)
	if err != nil {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	policy, err := openWindowsRelayCapacityPolicyJournal(control, hostOwner)
	if err != nil {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	defer clear(policy.key[:])
	state, revision, err := policy.storageState()
	if err != nil || state != "READY" || revision != 1 {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	journal, err := openWindowsRelayCapacityCommandJournal(control, identity, hostOwner)
	if err != nil {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	defer clear(journal.key[:])
	records, err := journal.readLocked()
	if err != nil || len(records) == 0 {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	last := records[len(records)-1]
	phase := windowsRelayCapacityRecordString(last, "phase")
	command, ok := last["command"].(map[string]any)
	if !ok || (phase != "OPEN_INTENT" && phase != "OPEN_CONFIRMED") ||
		windowsRelayCapacityRecordString(command, "desiredState") != "OPEN" ||
		windowsRelayCapacityRecordString(command, "capacityRevision") != "1" ||
		windowsRelayCapacityRecordString(command, "runtimeInstanceID") != runtime ||
		windowsRelayCapacityRecordString(command, "commandRevision") != req.CommandRevision ||
		windowsRelayCapacityRecordString(command, "operationID") != req.OperationID ||
		windowsRelayCapacityRecordString(last, "commandDigest") != req.CommandDigest ||
		!journal.policyMatches(command) ||
		!snapshot.matchesStoredCommand(command, req.CommandRevision, req.CommandDigest) ||
		snapshot.f.digest != windowsRelayCapacityRecordString(command, "hostAuthorityHead") {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	policies, err := policy.read("policy")
	if err != nil || len(policies) != 1 {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	selected, err := windowsRelayCapacityDecodeRecord(policies[0])
	if err != nil {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	heads, err := policy.read("head")
	if err != nil || len(heads) != 1 {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	head, err := windowsRelayCapacityDecodeRecord(heads[0])
	if err != nil {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	projected, err := windowsRelayCapacityProjection(selected, head, policy.key)
	if err != nil || !windowsRelayCapacityMatchesProjection(snapshot.s, projected) {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	var observation struct {
		WireVersion   string          `json:"wireVersion"`
		BrokerBudgets json.RawMessage `json:"brokerBudgets"`
	}
	operatorPlan, planOK := selected["operatorPlan"].(map[string]any)
	if !planOK || json.Unmarshal(observed, &observation) != nil || observation.WireVersion != "3" ||
		!validWindowsRelayCapacityBrokerBudgets(observation.BrokerBudgets) ||
		windowsRelayCapacityRecordDigest("pawtalk/relay-capacity/broker-budget/v1", observation.BrokerBudgets) !=
			windowsRelayCapacityRecordString(operatorPlan, "brokerBudgetDigest") {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	stillCurrent := func() bool {
		currentEpoch, e := windowsRelayCapacityPinnedProcessEpoch(active)
		return e == nil && currentEpoch["serverPID"] == epoch["serverPID"] &&
			currentEpoch["serverCreatedFiletime"] == epoch["serverCreatedFiletime"] &&
			owner.communityCurrent.Load() == active && active.live() && live() && ctx.Err() == nil &&
			windowsRelaySameSignedCapacityObservation(session, sequence, observed) &&
			windowsRelayCapacityCommandCurrentF(owner.root, control, binding.Project, command)
	}
	if !stillCurrent() {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	if phase == "OPEN_INTENT" {
		if armWindowsRelayCapacityReadySCM(ctx, owner.root, active.process.wrapperPID, stillCurrent) != nil {
			return nil, errWindowsRelayCapacityOpenConfirm
		}
	} else if !windowsRelayCapacityReadySCMForProcess(owner.root, active.process.wrapperPID) {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	if !stillCurrent() {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	if phase == "OPEN_INTENT" {
		_, err = journal.appendLocked(lease, "OPEN_CONFIRMED", command, req.CommandRevision, req.CommandDigest,
			func(c map[string]any, r, d string) bool {
				return r == req.CommandRevision && d == req.CommandDigest &&
					snapshot.matchesStoredCommand(c, r, d) && stillCurrent()
			}, func(next string, c map[string]any) bool {
				return next == "OPEN_CONFIRMED" && windowsRelayCapacitySameCommand(c, command) && stillCurrent()
			}, epoch)
		if err != nil {
			return nil, errWindowsRelayCapacityOpenConfirm
		}
	} else if windowsRelayCapacityRecordString(last, "schemaVersion") != "2" ||
		windowsRelayCapacityRecordString(last, "serverPID") != epoch["serverPID"] ||
		windowsRelayCapacityRecordString(last, "serverCreatedFiletime") != epoch["serverCreatedFiletime"] ||
		windowsRelayCapacityRecordString(last, "serverServiceSID") != epoch["serverServiceSID"] ||
		windowsRelayCapacityRecordString(last, "serverImageSHA256") != epoch["serverImageSHA256"] {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	response := windowsRelayCapacityOpenConfirmResponse{Operation: "capacity-open-confirm-result",
		Nonce: req.Nonce, ObservationNonce: req.ObservationNonce, RuntimeInstanceID: runtime,
		CommandDigest: req.CommandDigest, Phase: "OPEN_CONFIRMED"}
	mac, err := windowsRelayHostFrameMAC(secret, windowsRelayCapacityOpenConfirmResponseDomain,
		windowsRelayCapacityOpenConfirmResponseFields(response))
	if err != nil {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	response.MAC = hex.EncodeToString(mac)
	return json.Marshal(response)
}
