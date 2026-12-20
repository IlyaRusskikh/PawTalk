//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

const windowsRelayCapacityWaitResponseDomain = "pawtalk/relay-capacity/wait-response/v1"
const windowsRelayCapacityWaitLimit = 3 * time.Second

// The legacy bridge has a five-second authenticated pipe deadline and the
// Server already backs off between idle polls. Keep room for SCM scheduling
// and both Host readiness checks before returning an idle response.
const windowsRelayLegacyCapacityWaitLimit = time.Second

type windowsRelayCapacityWaitResponse struct {
	Operation         string `json:"operation"`
	Phase             string `json:"phase"`
	IntentDigest      string `json:"intentDigest"`
	OperationID       string `json:"operationID"`
	RuntimeInstanceID string `json:"runtimeInstanceID"`
	MAC               string `json:"mac"`
}

type windowsRelayCapacityReadyIntent struct {
	digest, operationID string
}

// Ready is only a wake-up hint. It never grants DDL and only the rebound phase
// can be announced. Every later schema operation needs a new signed snapshot.
func windowsRelayCapacityReboundReady(root string, owner *windows.SID,
	binding windowsRelayWorkerBinding, runtimeID, artifactSHA string) (windowsRelayCapacityReadyIntent, bool) {
	_, rebound, phase, ok := openWindowsRelayCapacitySchemaScope(root, owner, binding, runtimeID, artifactSHA)
	if !ok || phase != "VIRGIN" {
		return windowsRelayCapacityReadyIntent{}, false
	}
	return windowsRelayCapacityReadyIntent{rebound.RecordDigest, rebound.Activation.OperationID}, true
}

func openWindowsRelayCapacitySchemaScope(root string, owner *windows.SID,
	binding windowsRelayWorkerBinding, runtimeID, artifactSHA string) (*windowsRelayCapacitySchemaJournal,
	windowsRelayCapacityRuntimeRebound, string, bool) {
	journal, rebound, phase, ok := readWindowsRelayCapacitySchemaScope(root, owner, binding, runtimeID, artifactSHA)
	// Crash after PREPARE needs a separate recovery proof and must never be
	// advertised as a fresh first-schema activation. CONFIRMED is observable
	// for diagnostics but does not permit another challenge.
	return journal, rebound, phase, ok && (phase == "VIRGIN" || phase == "SCHEMA_PREPARED")
}

func readWindowsRelayCapacitySchemaScope(root string, owner *windows.SID,
	binding windowsRelayWorkerBinding, runtimeID, artifactSHA string) (*windowsRelayCapacitySchemaJournal,
	windowsRelayCapacityRuntimeRebound, string, bool) {
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	rebound, err := readWindowsRelayCapacityRuntimeRebound(control, owner)
	if err != nil || rebound.ServerArtifactSHA256 != artifactSHA ||
		rebound.Activation.Project != binding.Project ||
		rebound.Activation.RelayID != binding.RelayID ||
		rebound.Activation.Generation != binding.Generation ||
		rebound.Activation.RuntimeID != runtimeID {
		return nil, windowsRelayCapacityRuntimeRebound{}, "", false
	}
	identity, err := openWindowsRelayCapacityHostIdentity(control, binding.Project, owner)
	if err != nil {
		return nil, windowsRelayCapacityRuntimeRebound{}, "", false
	}
	journal, err := openWindowsRelayCapacitySchemaJournal(identity, owner)
	if err != nil {
		return nil, windowsRelayCapacityRuntimeRebound{}, "", false
	}
	phase, _, err := journal.read()
	if err != nil || (phase != "VIRGIN" && phase != "SCHEMA_PREPARED" && phase != "SCHEMA_CONFIRMED") {
		return nil, windowsRelayCapacityRuntimeRebound{}, "", false
	}
	return journal, rebound, phase, true
}

// This method owns session.mu. It must be dispatched outside session.handle,
// which owns that mutex already. The three-second bounded idle wait avoids a
// tight Server poll while allowing the next call to see a new protected intent.
func (session *windowsRelayCommunityAuthoritySession) waitWindowsRelayCapacity(
	ctx context.Context, request []byte, live func() bool, ready func() (windowsRelayCapacityReadyIntent, bool)) ([]byte, error) {
	if session == nil || ctx == nil || ctx.Err() != nil || live == nil || !live() || ready == nil ||
		!bytes.Equal(request, []byte(`{"operation":"capacity-wait"}`)) {
		return nil, errWindowsRelayCommunityCommandsUnavailable
	}
	busy := func() bool {
		session.mu.Lock()
		defer session.mu.Unlock()
		return session.schemaInFlight
	}
	if busy() {
		return []byte(`{"operation":"capacity-busy"}`), nil
	}
	read := func() (windowsRelayCapacityReadyIntent, bool) {
		session.mu.Lock()
		defer session.mu.Unlock()
		if !session.issued || session.genesis != "" || session.secret == [32]byte{} ||
			session.schemaInFlight || !live() || ctx.Err() != nil {
			return windowsRelayCapacityReadyIntent{}, false
		}
		intent, ok := ready()
		return intent, ok && windowsRelayLaunchHex(intent.digest, 64) &&
			windowsRelayLaunchHex(intent.operationID, 64)
	}
	intent, ok := read()
	if !ok {
		timer := time.NewTimer(windowsRelayCapacityWaitLimit)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return nil, errWindowsRelayCommunityCommandsUnavailable
		case <-timer.C:
		}
		intent, ok = read()
	}
	if !ok {
		if busy() {
			return []byte(`{"operation":"capacity-busy"}`), nil
		}
		return []byte(`{"operation":"capacity-idle"}`), nil
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	if !session.issued || session.secret == [32]byte{} || !live() || ctx.Err() != nil {
		return nil, errWindowsRelayCommunityCommandsUnavailable
	}
	response := windowsRelayCapacityWaitResponse{Operation: "capacity-ready", Phase: "RUNTIME_REBOUND",
		IntentDigest: intent.digest, OperationID: intent.operationID, RuntimeInstanceID: session.runtimeID}
	mac, err := windowsRelayHostFrameMAC(session.secret, windowsRelayCapacityWaitResponseDomain,
		[]string{response.Phase, response.IntentDigest, response.OperationID, response.RuntimeInstanceID})
	if err != nil || !live() || ctx.Err() != nil {
		return nil, errWindowsRelayCommunityCommandsUnavailable
	}
	response.MAC = hex.EncodeToString(mac)
	return json.Marshal(response)
}

// Legacy F can continue to provide fresh signed observations while the
// operator workflow is pending. A legacy wait never returns a ready signal.
func (session *windowsRelayCommunityAuthoritySession) waitWindowsRelayLegacyCapacity(
	ctx context.Context, request []byte, live func() bool,
	ready func() (windowsRelayCapacityReadyIntent, bool)) ([]byte, error) {
	if session == nil || ctx == nil || ctx.Err() != nil || live == nil || !live() ||
		ready == nil || !bytes.Equal(request, []byte(`{"operation":"capacity-wait"}`)) {
		return nil, errWindowsRelayCommunityCommandsUnavailable
	}
	session.mu.Lock()
	issued := session.issued && session.secret != [32]byte{}
	session.mu.Unlock()
	if !issued {
		return nil, errWindowsRelayCommunityCommandsUnavailable
	}
	intent, ok := ready()
	if !ok {
		timer := time.NewTimer(windowsRelayLegacyCapacityWaitLimit)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return nil, errWindowsRelayCommunityCommandsUnavailable
		case <-timer.C:
		}
		intent, ok = ready()
	}
	if !live() || ctx.Err() != nil {
		return nil, errWindowsRelayCommunityCommandsUnavailable
	}
	if !ok {
		return []byte(`{"operation":"capacity-idle"}`), nil
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	if !session.issued || session.secret == [32]byte{} || !live() || ctx.Err() != nil ||
		!windowsRelayLaunchHex(intent.digest, 64) || !windowsRelayLaunchHex(intent.operationID, 64) {
		return nil, errWindowsRelayCommunityCommandsUnavailable
	}
	response := windowsRelayCapacityWaitResponse{Operation: "capacity-cutover-ready", Phase: "QUIESCE_REQUESTED",
		IntentDigest: intent.digest, OperationID: intent.operationID, RuntimeInstanceID: session.runtimeID}
	mac, err := windowsRelayHostFrameMAC(session.secret, windowsRelayCapacityWaitResponseDomain,
		[]string{response.Phase, response.IntentDigest, response.OperationID, response.RuntimeInstanceID})
	if err != nil || !live() || ctx.Err() != nil {
		return nil, errWindowsRelayCommunityCommandsUnavailable
	}
	response.MAC = hex.EncodeToString(mac)
	return json.Marshal(response)
}

func windowsRelayInstalledArtifactDigest(image [sha256.Size]byte) string {
	return hex.EncodeToString(image[:])
}

// The installed native-only lane delegates ordinary calls to the existing
// session handler. Neither this dispatch nor capacity-ready routes DDL.
func handleWindowsRelayNativeCommunityCall(ctx context.Context, session *windowsRelayCommunityAuthoritySession,
	request []byte, live func() bool, root string, owner *windows.SID, artifactSHA string,
	active ...*windowsRelayPinnedCommunitySession) ([]byte, error) {
	if session == nil {
		return nil, errWindowsRelayCommunityCommandsUnavailable
	}
	var pinned *windowsRelayPinnedCommunitySession
	if len(active) == 1 {
		pinned = active[0]
	} else if len(active) != 0 {
		return nil, errWindowsRelayCommunityCommandsUnavailable
	}
	if windowsRelayIsDenyCapability(request) {
		return session.nativeDenyPolicyCapability(ctx, request, live, root)
	}
	if bytes.Contains(request, []byte(`"deny-policy-transition"`)) {
		return session.nativeDenyPolicyTransition(ctx, request, live, root, owner)
	}
	if bytes.Equal(request, []byte(`{"operation":"schema-challenge"}`)) ||
		bytes.Contains(request, []byte(`"SCHEMA_PREPARE"`)) ||
		bytes.Contains(request, []byte(`"SCHEMA_CONFIRM"`)) {
		return handleWindowsRelayNativeSchemaCall(ctx, session, request, live, root, owner, artifactSHA)
	}
	if bytes.Contains(request, []byte(`"operation":"capacity-poll"`)) {
		return handleWindowsRelayNativeCommandPoll(ctx, session, request, live, root, owner, artifactSHA, pinned)
	}
	if bytes.Contains(request, []byte(`"operation":"capacity-drained"`)) {
		return handleWindowsRelayNativeDrained(ctx, session, request, live, root, owner, artifactSHA, pinned)
	}
	if bytes.Contains(request, []byte(`"operation":"capacity-proof"`)) {
		return handleWindowsRelayNativeProof(ctx, session, request, live, root, owner, artifactSHA, pinned)
	}
	if bytes.Contains(request, []byte(`"operation":"capacity-launch-plan"`)) {
		return handleWindowsRelayNativePlanCall(ctx, session, request, live, root, owner, artifactSHA, pinned)
	}
	if !bytes.Equal(request, []byte(`{"operation":"capacity-wait"}`)) {
		return session.handle(ctx, request, live)
	}
	return session.waitWindowsRelayCapacity(ctx, request, live, func() (windowsRelayCapacityReadyIntent, bool) {
		return windowsRelayCapacityReboundReady(root, owner, session.binding, session.runtimeID, artifactSHA)
	})
}
