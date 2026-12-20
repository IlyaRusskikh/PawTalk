//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"

	"golang.org/x/sys/windows"
)

var errWindowsRelayCapacityPlanRoute = errors.New("Windows Relay selected plan is unavailable")

const windowsRelayCapacityPlanSessionDomain = "pawtalk/relay-capacity/windows-plan-session/v1\n"
const windowsRelayCapacityPlanResponseDomain = "pawtalk/relay-capacity/windows-plan-response/v1"

// The plan is process-bound data, never a permit to create P or open Relay.
// Caller runs on the exact native Community pipe, outside session.handle's lock.
func handleWindowsRelayNativePlanCall(ctx context.Context, session *windowsRelayCommunityAuthoritySession,
	request []byte, live func() bool, root string, owner *windows.SID, artifactSHA string,
	active ...*windowsRelayPinnedCommunitySession) ([]byte, error) {
	if session != nil {
		session.planRouteStage.Store(1)
	}
	if session == nil || ctx == nil || ctx.Err() != nil || live == nil || !live() ||
		owner == nil || !owner.IsValid() || len(request) > windowsRelayFrameLimit ||
		rejectDuplicateJSON(request) != nil {
		return nil, errWindowsRelayCapacityPlanRoute
	}
	var query struct {
		Operation string `json:"operation"`
		Nonce     string `json:"nonce"`
	}
	if json.Unmarshal(request, &query) != nil || query.Operation != "capacity-launch-plan" ||
		!windowsRelayCapacityRecordHex(query.Nonce, false) {
		return nil, errWindowsRelayCapacityPlanRoute
	}
	canonical, _ := json.Marshal(query)
	if !bytes.Equal(canonical, request) {
		return nil, errWindowsRelayCapacityPlanRoute
	}
	session.planRouteStage.Store(2)
	session.mu.Lock()
	issued, native := session.issued, session.genesis == ""
	binding, runtime, secret := session.binding, session.runtimeID, session.secret
	session.mu.Unlock()
	defer clear(secret[:])
	if !issued || !native || secret == [32]byte{} ||
		!windowsRelayFloorProject.MatchString(binding.Project) ||
		!windowsRelayCapacityRecordHex(binding.RelayID, false) ||
		!windowsRelayCapacityRecordHex(binding.Generation, false) ||
		!windowsRelayCapacityRecordHex(runtime, false) {
		return nil, errWindowsRelayCapacityPlanRoute
	}
	session.planRouteStage.Store(3)
	lease, err := acquireWindowsRelayHostOperationLock(ctx, root)
	if err != nil {
		return nil, errWindowsRelayCapacityPlanRoute
	}
	defer lease.close()
	session.planRouteStage.Store(4)
	_, _, phase, firstScope := readWindowsRelayCapacitySchemaScope(root, owner, binding, runtime, artifactSHA)
	if (!firstScope || phase != "SCHEMA_CONFIRMED") &&
		(len(active) != 1 || !qualifyWindowsRelaySuccessorPlanScope(ctx, lease, active[0],
			session, live, root, owner, binding, runtime, artifactSHA)) {
		return nil, errWindowsRelayCapacityPlanRoute
	}
	session.planRouteStage.Store(5)
	selected, err := readWindowsRelayCapacitySelectedPlan(lease.control, owner,
		binding.RelayID, binding.Generation)
	if err != nil {
		return nil, errWindowsRelayCapacityPlanRoute
	}
	session.planRouteStage.Store(6)
	dir, err := openWindowsRelayFloorDirectoryReadOnly(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return nil, errWindowsRelayCapacityPlanRoute
	}
	floor, err := dir.readHostVerifiedSnapshot(root)
	dir.close()
	if err != nil {
		return nil, errWindowsRelayCapacityPlanRoute
	}
	session.planRouteStage.Store(7)
	view, err := qualifyWindowsRelayNativeFloorSnapshot(floor)
	if err != nil || view.floor.Project != binding.Project ||
		view.floor.Authority.RelayID != binding.RelayID ||
		view.floor.Authority.Generation != binding.Generation ||
		view.floor.Authority.Pending != nil || view.floor.Authority.GenesisAvailable != nil ||
		view.floor.Authority.Quarantined != nil || view.floor.Authority.Reset != nil ||
		view.floor.MinimumProtocol < 2 {
		return nil, errWindowsRelayCapacityPlanRoute
	}
	session.planRouteStage.Store(8)
	policy, err := openWindowsRelayCapacityPolicyJournal(filepath.Join(root, "var", "lib", "pawtalk-manager"), owner)
	if err != nil {
		return nil, errWindowsRelayCapacityPlanRoute
	}
	defer clear(policy.key[:])
	session.planRouteStage.Store(9)
	state, _, err := policy.storageState()
	if err != nil || state != "EMPTY" && state != "READY" {
		return nil, errWindowsRelayCapacityPlanRoute
	}
	session.planRouteStage.Store(10)
	if state == "READY" {
		policies, err := policy.read("policy")
		if err != nil || len(policies) == 0 {
			return nil, errWindowsRelayCapacityPlanRoute
		}
		latest, err := windowsRelayCapacityDecodeRecord(policies[len(policies)-1])
		if err != nil || windowsRelayCapacityRecordString(latest, "schemaVersion") != "2" ||
			!windowsRelayCapacityPlanPolicyMatches(selected, latest) {
			return nil, errWindowsRelayCapacityPlanRoute
		}
	}
	session.planRouteStage.Store(11)
	mac := hmac.New(sha256.New, secret[:])
	_, _ = mac.Write([]byte(windowsRelayCapacityPlanSessionDomain))
	_, _ = mac.Write([]byte(runtime))
	sessionNonce := hex.EncodeToString(mac.Sum(nil))
	plan := map[string]any{"schemaVersion": "2", "binding": map[string]any{
		"relayID": binding.RelayID, "relayGeneration": binding.Generation,
		"runtimeInstanceID": runtime, "sessionNonce": sessionNonce},
		"limits": selected["limits"], "operatorPlan": selected["operatorPlan"],
		"brokerBudgets": selected["brokerBudgets"]}
	response := map[string]any{"operation": "capacity-launch-plan-result", "nonce": query.Nonce,
		"runtimeInstanceID": runtime, "sessionNonce": sessionNonce, "plan": plan}
	payload, err := json.Marshal(response)
	if err != nil || len(payload) > windowsRelayFrameLimit-128 {
		return nil, errWindowsRelayCapacityPlanRoute
	}
	session.planRouteStage.Store(12)
	response["mac"] = windowsRelayCapacityRecordMAC(secret, windowsRelayCapacityPlanResponseDomain, payload)
	encoded, err := json.Marshal(response)
	session.mu.Lock()
	stillCurrent := session.issued && session.genesis == "" && session.runtimeID == runtime &&
		session.binding == binding && session.secret == secret
	session.mu.Unlock()
	if err != nil || len(encoded) > windowsRelayFrameLimit || !stillCurrent || !live() || ctx.Err() != nil {
		return nil, errWindowsRelayCapacityPlanRoute
	}
	session.planRouteStage.Store(0)
	return encoded, nil
}

func windowsRelayCapacityPlanPolicyMatches(selected, policy map[string]any) bool {
	for _, field := range []string{"limits", "operatorPlan"} {
		left, e1 := json.Marshal(selected[field])
		right, e2 := json.Marshal(policy[field])
		if e1 != nil || e2 != nil || !bytes.Equal(left, right) {
			return false
		}
	}
	return true
}
