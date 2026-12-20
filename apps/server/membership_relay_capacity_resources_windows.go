//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/windows"
	"pawtalk/server/internal/relaypolicy"
)

const (
	relayWindowsResourcesPlanDomain      = "pawtalk/relay-capacity/windows-resources-plan/v1"
	relayWindowsResourcesOfferDomain     = "pawtalk/relay-capacity/windows-resources-offer/v1"
	relayWindowsResourcesRequestDomain   = "pawtalk/relay-capacity/windows-resources-request/v1"
	relayWindowsResourcesResponseDomain  = "pawtalk/relay-capacity/windows-resources-response/v1"
	relayWindowsResourcesClaimDomain     = "pawtalk/relay-capacity/windows-resources-claim/v1"
	relayWindowsResourcesConfirmedDomain = "pawtalk/relay-capacity/windows-resources-confirmed/v1"
)

type relayWindowsTransferredResources struct {
	payload, broker, checkpointPipe, checkpointStage windows.Handle
}

func (resources *relayWindowsTransferredResources) close() {
	if resources == nil {
		return
	}
	for _, handle := range []windows.Handle{resources.payload, resources.broker,
		resources.checkpointPipe, resources.checkpointStage} {
		if handle != 0 && handle != windows.InvalidHandle {
			_ = windows.CloseHandle(handle)
		}
	}
	*resources = relayWindowsTransferredResources{}
}

func relayWindowsCapacityLaunchPlanDigest(launch *relayCapacityLaunchPlan, binding relayHostBinding) string {
	if launch == nil || !binding.valid() || !relayCapacityHex(launch.runtime, false) ||
		!relayCapacityHex(launch.session, false) {
		return ""
	}
	full := map[string]any{"schemaVersion": "2", "binding": map[string]any{
		"relayID": binding.RelayID, "relayGeneration": binding.Generation,
		"runtimeInstanceID": launch.runtime, "sessionNonce": launch.session},
		"limits": launch.limits, "operatorPlan": launch.plan, "brokerBudgets": launch.brokerBudgets}
	raw, err := json.Marshal(full)
	if err != nil {
		return ""
	}
	return relayCapacityDigest(relayWindowsResourcesPlanDomain, raw)
}

func relayWindowsResourcesFrame(record map[string]any, domain string, secret [32]byte) ([]byte, error) {
	payload, err := json.Marshal(record)
	if err != nil || len(payload) > relayWindowsFrameLimit-128 {
		return nil, errRelayWindowsCapacityWire
	}
	record["mac"] = hex.EncodeToString(relayCapacityMAC(secret, domain, payload))
	wire, err := json.Marshal(record)
	if err != nil || len(wire) > relayWindowsFrameLimit {
		return nil, errRelayWindowsCapacityWire
	}
	return wire, nil
}

func decodeRelayWindowsResourcesFrame(raw []byte, fields []string, domain string,
	secret [32]byte) (map[string]any, error) {
	if secret == [32]byte{} || len(raw) == 0 || len(raw) > relayWindowsFrameLimit {
		return nil, errRelayWindowsCapacityWire
	}
	var record map[string]any
	if json.Unmarshal(raw, &record) != nil || !relayCapacityFields(record, fields) {
		return nil, errRelayWindowsCapacityWire
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, errRelayWindowsCapacityWire
	}
	payload, err := relayCapacityPayload(record, "mac")
	if err != nil || !relayCapacityValidMAC(relayCapacityString(record, "mac"), secret, domain, payload) {
		return nil, errRelayWindowsCapacityWire
	}
	return record, nil
}

func relayWindowsResourceHandle(raw any) (windows.Handle, bool) {
	value, ok := raw.(string)
	if !ok || value == "" || value[0] == '0' || len(value) > 20 {
		return 0, false
	}
	n, err := strconv.ParseUint(value, 10, 64)
	handle := windows.Handle(n)
	return handle, err == nil && n != 0 && handle != windows.InvalidHandle &&
		uint64(handle) == n && strconv.FormatUint(n, 10) == value
}

func relayWindowsResourcesSchemaEmpty(ctx context.Context, store *membershipStore,
	binding relayHostBinding) bool {
	if ctx == nil || ctx.Err() != nil || store == nil || !binding.valid() {
		return false
	}
	scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID,
		GenerationID: binding.Generation}
	f, state, err := store.readRelayCapacitySchemaStateWithFullF(ctx, scope)
	return err == nil && f.valid() && state == relayCapacitySchemaEmpty
}

func decodeRelayWindowsResourcesOffer(raw []byte, nonce, runtime, sessionNonce, planDigest string,
	binding relayHostBinding, secret [32]byte) (relayWindowsTransferredResources, string, string, error) {
	var empty relayWindowsTransferredResources
	record, err := decodeRelayWindowsResourcesFrame(raw,
		[]string{"operation", "nonce", "runtimeInstanceID", "sessionNonce", "planDigest",
			"relayID", "relayGeneration", "stateBinding", "handles", "mac"},
		relayWindowsResourcesResponseDomain, secret)
	if err != nil || relayCapacityString(record, "operation") != "capacity-resources-result" ||
		relayCapacityString(record, "nonce") != nonce ||
		relayCapacityString(record, "runtimeInstanceID") != runtime ||
		relayCapacityString(record, "sessionNonce") != sessionNonce ||
		relayCapacityString(record, "planDigest") != planDigest ||
		relayCapacityString(record, "relayID") != binding.RelayID ||
		relayCapacityString(record, "relayGeneration") != binding.Generation ||
		!relayCapacityHex(relayCapacityString(record, "stateBinding"), false) {
		return empty, "", "", errRelayWindowsCapacityWire
	}
	handles, ok := record["handles"].(map[string]any)
	if !ok || !relayCapacityFields(handles, []string{"payload", "broker", "checkpointPipe", "checkpointStage"}) {
		return empty, "", "", errRelayWindowsCapacityWire
	}
	values := []*windows.Handle{&empty.payload, &empty.broker, &empty.checkpointPipe, &empty.checkpointStage}
	for index, field := range []string{"payload", "broker", "checkpointPipe", "checkpointStage"} {
		var valid bool
		*values[index], valid = relayWindowsResourceHandle(handles[field])
		if !valid {
			return relayWindowsTransferredResources{}, "", "", errRelayWindowsCapacityWire
		}
		for prior := range index {
			if *values[index] == *values[prior] {
				return relayWindowsTransferredResources{}, "", "", errRelayWindowsCapacityWire
			}
		}
	}
	return empty, relayCapacityString(record, "stateBinding"),
		relayCapacityDigest(relayWindowsResourcesOfferDomain, raw), nil
}

// The signed offer names handles already duplicated into this exact process.
// Validate their object identities and ACLs before sending CLAIM. No broker,
// attachment or checkpoint stream is opened until Host CONFIRMED is verified.
func validateRelayWindowsTransferredResources(session *relayWindowsOrdinaryAuthoritySession,
	resources relayWindowsTransferredResources, root, room, stateBinding string) error {
	if session == nil || session.client == nil || session.client.discovery == nil ||
		!session.client.discovery.current() || !session.client.transport.alive() ||
		!relayCapacityHex(stateBinding, false) || !session.binding.valid() {
		return errRelayWindowsCapacityWire
	}
	owner, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return errRelayWindowsCapacityWire
	}
	for _, handle := range []windows.Handle{resources.payload, resources.broker,
		resources.checkpointPipe, resources.checkpointStage} {
		if handle == 0 || handle == windows.InvalidHandle || relayWindowsHandleInherited(handle) {
			return errRelayWindowsCapacityWire
		}
	}
	log.Print("DM Relay Windows scoped resource validation checking payload identity.")
	if !windowsRelayPayloadSecurity(resources.payload, owner) ||
		!windowsRelayPayloadMatchesScope(resources.payload, session.binding) {
		return errRelayWindowsCapacityWire
	}
	log.Print("DM Relay Windows scoped resource validation checking checkpoint identity.")
	if !windowsRelayCheckpointStageMatches(resources.broker, resources.payload) ||
		!windowsRelayCheckpointStageMatches(resources.checkpointStage, resources.payload) ||
		!windowsRelayCheckpointStageMatches(resources.broker, resources.checkpointStage) ||
		!windowsRelayCheckpointStageSecurity(resources.broker, owner, root) ||
		!windowsRelayCheckpointStageSecurity(resources.checkpointStage, owner, root) {
		return errRelayWindowsCapacityWire
	}
	log.Print("DM Relay Windows scoped resource validation checking the Host pipe.")
	if !windowsRelayCheckpointPipeMatchesPID(resources.checkpointPipe, session.client.transport.pid, owner) {
		return errRelayWindowsCapacityWire
	}
	log.Print("DM Relay Windows scoped resource validation checking the installed snapshot.")
	snapshot, err := pinWindowsRelayInstalledSnapshot(root, room, session.binding.Project,
		verifyWindowsRelayInstalledFileSecurity)
	if err != nil {
		return errRelayWindowsCapacityWire
	}
	defer snapshot.close()
	if snapshot.digest != stateBinding {
		return errRelayWindowsCapacityWire
	}
	log.Print("DM Relay Windows scoped resource validation checking exact installed paths.")
	for index, item := range []struct {
		path   string
		handle windows.Handle
	}{
		{filepath.Join(room, "relay-payload-"+session.binding.RelayID+"-"+session.binding.Generation), resources.payload},
		{windowsRelayInstalledBrokerPath(root, room, session.binding), resources.broker},
		{filepath.Join(root, "var", "lib", "pawtalk-manager", "relay-checkpoint-stage-"+session.binding.RuntimeID), resources.checkpointStage},
	} {
		pin, err := openWindowsRelayPinnedObject(item.path, true)
		if err != nil {
			log.Printf("DM Relay Windows scoped resource path %d could not be pinned; Relay remains closed.", index)
			return errRelayWindowsCapacityWire
		}
		match := sameWindowsRelayBrokerDirectory(windows.Handle(pin.Fd()), item.handle)
		_ = pin.Close()
		if !match {
			log.Printf("DM Relay Windows scoped resource path %d differs from the transferred handle; Relay remains closed.", index)
			return errRelayWindowsCapacityWire
		}
	}
	if !session.client.discovery.current() || !session.client.transport.alive() {
		return errRelayWindowsCapacityWire
	}
	return nil
}

// This transfer is an authority exchange, not permission to OPEN. On any
// ambiguous claim Relay stays closed; Host recovery must fence the process
// before attempting a new transfer. Unproven numeric IDs are never closed by
// the Server because they might identify an unrelated Community handle.
func (session *relayWindowsOrdinaryAuthoritySession) claimCapacityResources(ctx context.Context,
	store *membershipStore, launch *relayCapacityLaunchPlan, root, room string) (relayWindowsTransferredResources, string, error) {
	var empty relayWindowsTransferredResources
	stage := "SESSION"
	defer func() {
		if stage != "COMPLETE" {
			log.Printf("DM Relay Windows scoped resource transfer stopped at %s; Relay remains closed.", stage)
		}
	}()
	if session == nil || session.client == nil || session.client.discovery == nil ||
		session.genesis != "" || session.secret == [32]byte{} || store == nil ||
		ctx == nil || ctx.Err() != nil ||
		!session.client.discovery.current() {
		return empty, "", errRelayWindowsCapacityWire
	}
	runtime := session.client.discovery.runtimeID
	sessionNonce := relayWindowsCapacityPlanSessionNonce(session.secret, runtime)
	planDigest := relayWindowsCapacityLaunchPlanDigest(launch, session.binding)
	if launch == nil || launch.runtime != runtime || launch.session != sessionNonce ||
		!relayCapacityHex(planDigest, false) {
		return empty, "", errRelayWindowsCapacityWire
	}
	stage = "EMPTY_SCHEMA"
	log.Print("DM Relay Windows scoped resource transfer checking the closed schema.")
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil || random == [32]byte{} {
		return empty, "", errRelayWindowsCapacityWire
	}
	nonce := hex.EncodeToString(random[:])
	// The first transfer precedes physical broker-budget pinning. Furnish
	// the Host with a fresh signed F + EMPTY S/C v2 snapshot; v3 is only
	// possible after the transferred broker capability has been used closed.
	if !relayWindowsResourcesSchemaEmpty(ctx, store, session.binding) {
		return empty, "", errRelayWindowsCapacityWire
	}
	stage = "SIGNED_OBSERVATION"
	log.Print("DM Relay Windows scoped resource transfer refreshing the signed observation.")
	if _, err := session.observeCapacityNonceMode(ctx, store, false); err != nil {
		return empty, "", errRelayWindowsCapacityWire
	}
	stage = "OFFER_REQUEST"
	log.Print("DM Relay Windows scoped resource transfer requesting Host resources.")
	request := map[string]any{"operation": "capacity-resources", "nonce": nonce,
		"runtimeInstanceID": runtime, "sessionNonce": sessionNonce, "planDigest": planDigest}
	wire, err := relayWindowsResourcesFrame(request, relayWindowsResourcesRequestDomain, session.secret)
	if err != nil {
		return empty, "", err
	}
	reply, err := session.client.exchangeFrame(ctx, wire)
	if err != nil || ctx.Err() != nil || !session.client.discovery.current() {
		return empty, "", errRelayWindowsCapacityWire
	}
	stage = "OFFER_DECODE"
	log.Print("DM Relay Windows scoped resource offer received; validating its authenticated contents.")
	resources, stateBinding, offerDigest, err := decodeRelayWindowsResourcesOffer(reply,
		nonce, runtime, sessionNonce, planDigest, session.binding, session.secret)
	if err != nil {
		return empty, "", err
	}
	stage = "HANDLE_VALIDATION"
	log.Print("DM Relay Windows scoped resource offer authenticated; validating exact handles.")
	if validateRelayWindowsTransferredResources(session, resources, root, room, stateBinding) != nil {
		// Numeric IDs are not proven to be ours. Host owns cleanup of the
		// unclaimed offer; closing them here could close a Community handle.
		return empty, "", errRelayWindowsCapacityWire
	}
	stage = "CLAIM_OBSERVATION"
	log.Print("DM Relay Windows scoped resource handles validated; refreshing claim observation.")
	// Handle validation may take longer than the Host's five-second
	// observation lease on a slow disk. Refresh the signed EMPTY snapshot
	// before CLAIM without changing the exact offered handles or plan.
	if !relayWindowsResourcesSchemaEmpty(ctx, store, session.binding) {
		return empty, "", errRelayWindowsCapacityWire
	}
	if _, err := session.observeCapacityNonceMode(ctx, store, false); err != nil {
		return empty, "", errRelayWindowsCapacityWire
	}
	stage = "CLAIM_REQUEST"
	log.Print("DM Relay Windows scoped resource transfer claiming authenticated handles.")
	claim := map[string]any{"operation": "capacity-resources-claim", "nonce": nonce,
		"runtimeInstanceID": runtime, "sessionNonce": sessionNonce, "planDigest": planDigest,
		"offerDigest": offerDigest}
	claimWire, err := relayWindowsResourcesFrame(claim, relayWindowsResourcesClaimDomain, session.secret)
	if err != nil {
		return empty, "", err
	}
	// Retrying the identical claim resolves a lost confirmation without
	// duplicating handles or asserting that a timed-out request failed.
	for attempt := 0; attempt < 3 && ctx.Err() == nil; attempt++ {
		if attempt > 0 {
			if !relayWindowsResourcesSchemaEmpty(ctx, store, session.binding) {
				return empty, "", errRelayWindowsCapacityWire
			}
			if _, err := session.observeCapacityNonceMode(ctx, store, false); err != nil {
				return empty, "", errRelayWindowsCapacityWire
			}
		}
		confirmedWire, exchangeErr := session.client.exchangeFrame(ctx, claimWire)
		if exchangeErr != nil || !session.client.discovery.current() {
			continue
		}
		stage = "CLAIM_CONFIRMATION"
		confirmed, decodeErr := decodeRelayWindowsResourcesFrame(confirmedWire,
			[]string{"operation", "nonce", "runtimeInstanceID", "sessionNonce", "planDigest", "offerDigest", "mac"},
			relayWindowsResourcesConfirmedDomain, session.secret)
		if decodeErr != nil || relayCapacityString(confirmed, "operation") != "capacity-resources-confirmed" ||
			relayCapacityString(confirmed, "nonce") != nonce ||
			relayCapacityString(confirmed, "runtimeInstanceID") != runtime ||
			relayCapacityString(confirmed, "sessionNonce") != sessionNonce ||
			relayCapacityString(confirmed, "planDigest") != planDigest ||
			relayCapacityString(confirmed, "offerDigest") != offerDigest ||
			validateRelayWindowsTransferredResources(session, resources, root, room, stateBinding) != nil {
			return empty, "", errRelayWindowsCapacityWire
		}
		stage = "COMPLETE"
		return resources, stateBinding, nil
	}
	// A lost CONFIRMED may leave Host-owned handles in this process. Keep
	// Relay closed and require controlled process recovery; do not close IDs
	// whose ownership is now ambiguous.
	return empty, "", errRelayWindowsCapacityWire
}
