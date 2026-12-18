//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"

	"golang.org/x/sys/windows"
)

var errWindowsRelayCapacityFirstOpen = errors.New("Windows Relay first OPEN intent is unavailable")

type windowsRelayCapacityFirstOpenCommand struct {
	Action     string `json:"action"`
	Project    string `json:"project"`
	RelayID    string `json:"relayId"`
	Generation string `json:"generation"`
}

func parseWindowsRelayCapacityFirstOpenCommand(raw string) (windowsRelayCapacityFirstOpenCommand, bool) {
	var c windowsRelayCapacityFirstOpenCommand
	if len(raw) == 0 || len(raw) > windowsRelayOperatorCommandLimit ||
		rejectDuplicateJSON([]byte(raw)) != nil || json.Unmarshal([]byte(raw), &c) != nil ||
		c.Action != "begin-first-open-native" || !windowsRelayFloorProject.MatchString(c.Project) ||
		!windowsRelayLaunchHex(c.RelayID, 64) || !windowsRelayLaunchHex(c.Generation, 64) {
		return windowsRelayCapacityFirstOpenCommand{}, false
	}
	canonical, _ := json.Marshal(c)
	return c, string(canonical) == raw
}

func windowsRelaySameSignedCapacityObservation(session *windowsRelayCommunityAuthoritySession,
	sequence uint64, raw []byte) bool {
	if session == nil || sequence == 0 || len(raw) == 0 {
		return false
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	return session.capacitySequence == sequence && bytes.Equal(session.capacityObserved, raw)
}

// The operator publishes only OPEN_INTENT. Server independently obtains a
// request-local Host proof, commits S/C closed, and waits for Host confirmation.
func (owner *windowsRelayResidentOwner) beginFirstCapacityOpenNative(ctx context.Context, raw string,
	authorized func() bool) ([]byte, error) {
	command, ok := parseWindowsRelayCapacityFirstOpenCommand(raw)
	if owner == nil || ctx == nil || ctx.Err() != nil || !ok || authorized == nil || !authorized() {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	active := owner.communityCurrent.Load()
	if active == nil || !active.plan.native || !active.live() ||
		active.plan.binding.Project != command.Project || active.plan.binding.RelayID != command.RelayID ||
		active.plan.binding.Generation != command.Generation {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	current, err := owner.inspectInstalledPlan(ctx)
	if err != nil || !windowsRelayCapacitySameNativePlan(active.plan, current) {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	fresh, err := owner.awaitFreshPinnedCapacityObservationState(ctx, active.plan.binding, true, "EMPTY")
	if err != nil || fresh.active != active || fresh.snapshot == nil ||
		!windowsRelayCapacityEmptyWitnessMatches(fresh, active.session.capacitySnapshot.Load(),
			active.session.policySnapshot.Load()) {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	active.session.mu.Lock()
	runtime, secret := active.session.runtimeID, active.session.secret
	observed := bytes.Clone(active.session.capacityObserved)
	sequence := active.session.capacitySequence
	issued := active.session.issued && active.session.genesis == ""
	active.session.mu.Unlock()
	defer clear(secret[:])
	var observation struct {
		WireVersion   string          `json:"wireVersion"`
		BrokerBudgets json.RawMessage `json:"brokerBudgets"`
	}
	if !issued || secret == [32]byte{} || json.Unmarshal(observed, &observation) != nil ||
		observation.WireVersion != "3" || sequence != fresh.snapshot.sequence ||
		!validWindowsRelayCapacityBrokerBudgets(observation.BrokerBudgets) {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user.User.Sid == nil {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	defer lease.close()
	if !authorized() || owner.communityCurrent.Load() != active || !active.live() ||
		!windowsRelayCapacityEmptyWitnessMatches(fresh, active.session.capacitySnapshot.Load(),
			active.session.policySnapshot.Load()) {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	control := filepath.Join(owner.root, "var", "lib", "pawtalk-manager")
	if _, _, phase, valid := readWindowsRelayCapacitySchemaScope(owner.root, user.User.Sid,
		active.plan.binding, runtime, windowsRelayInstalledArtifactDigest(active.plan.imageSHA256)); !valid || phase != "SCHEMA_CONFIRMED" {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	selected, err := readWindowsRelayCapacitySelectedPlan(control, user.User.Sid, command.RelayID, command.Generation)
	if err != nil {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	selectedBudgets, _ := json.Marshal(selected["brokerBudgets"])
	if !bytes.Equal(observation.BrokerBudgets, selectedBudgets) {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	identity, err := openWindowsRelayCapacityHostIdentity(control, command.Project, user.User.Sid)
	if err != nil {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	policy, err := openWindowsRelayCapacityPolicyJournal(control, user.User.Sid)
	if err != nil {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	defer clear(policy.key[:])
	state, revision, err := policy.storageState()
	if err != nil || state != "READY" || revision != 1 {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	journal, err := openWindowsRelayCapacityCommandJournal(control, identity, user.User.Sid)
	if err != nil {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	defer clear(journal.key[:])
	records, err := journal.readLocked()
	if err != nil || len(records) == 0 {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	last := records[len(records)-1]
	phase := windowsRelayCapacityRecordString(last, "phase")
	prior, ok := last["command"].(map[string]any)
	if !ok || (phase != "POLICY_COMMITTED" && phase != "OPEN_INTENT") ||
		windowsRelayCapacityRecordString(prior, "relayID") != command.RelayID ||
		windowsRelayCapacityRecordString(prior, "relayGeneration") != command.Generation ||
		windowsRelayCapacityRecordString(prior, "runtimeInstanceID") != runtime ||
		windowsRelayCapacityRecordString(prior, "hostAuthorityHead") != fresh.snapshot.f.digest ||
		windowsRelayCapacityRecordString(prior, "capacityRevision") != "1" ||
		!windowsRelayCapacityCommandCurrentF(owner.root, control, command.Project, prior) {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	sessionMAC := hmac.New(sha256.New, secret[:])
	_, _ = sessionMAC.Write([]byte(windowsRelayCapacityPlanSessionDomain))
	_, _ = sessionMAC.Write([]byte(runtime))
	if windowsRelayCapacityRecordString(prior, "sessionNonce") != hex.EncodeToString(sessionMAC.Sum(nil)) {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	if !journal.policyMatches(prior) {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	if phase == "OPEN_INTENT" {
		return json.Marshal(map[string]string{"phase": "OPEN_INTENT_RELAY_CLOSED",
			"operationID": windowsRelayCapacityRecordString(prior, "operationID")})
	}
	if windowsRelayCapacityRecordString(prior, "desiredState") != "DRAIN" ||
		windowsRelayCapacityRecordString(prior, "commandRevision") != "1" ||
		windowsRelayCapacityRecordString(last, "observedServerRevision") != "0" ||
		windowsRelayCapacityRecordString(last, "observedServerDigest") != windowsRelayCapacityZeroDigest {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	var operation [32]byte
	if _, err = rand.Read(operation[:]); err != nil || operation == [32]byte{} {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	next := make(map[string]any, len(prior))
	for k, v := range prior {
		next[k] = v
	}
	next["desiredState"] = "OPEN"
	next["commandRevision"] = "2"
	next["operationID"] = hex.EncodeToString(operation[:])
	if !journal.policyMatches(next) {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	stillCurrent := func() bool {
		return authorized() && ctx.Err() == nil && owner.life.Err() == nil &&
			owner.communityCurrent.Load() == active && active.live() &&
			windowsRelaySameSignedCapacityObservation(active.session, sequence, observed) &&
			windowsRelayCapacityEmptyWitnessMatches(fresh, active.session.capacitySnapshot.Load(),
				active.session.policySnapshot.Load()) &&
			windowsRelayCapacityCommandCurrentF(owner.root, control, command.Project, next)
	}
	if !stillCurrent() {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	_, err = journal.appendLocked(lease, "OPEN_INTENT", next, "0", windowsRelayCapacityZeroDigest, nil,
		func(phase string, candidate map[string]any) bool {
			return phase == "OPEN_INTENT" && windowsRelayCapacitySameCommand(candidate, next) && stillCurrent()
		})
	if err != nil {
		return nil, errWindowsRelayCapacityFirstOpen
	}
	return json.Marshal(map[string]string{"phase": "OPEN_INTENT_RELAY_CLOSED",
		"operationID": hex.EncodeToString(operation[:])})
}
