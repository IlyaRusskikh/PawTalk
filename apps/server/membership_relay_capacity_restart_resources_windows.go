//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"

	"golang.org/x/sys/windows"
)

const relayWindowsRestartResourcesRequestDomain = "pawtalk/relay-capacity/windows-restart-resources-request/v1"
const relayWindowsRestartResourcesResponseDomain = "pawtalk/relay-capacity/windows-restart-resources-response/v1"
const relayWindowsRestartResourcesClaimDomain = "pawtalk/relay-capacity/windows-restart-resources-claim/v1"
const relayWindowsRestartResourcesConfirmedDomain = "pawtalk/relay-capacity/windows-restart-resources-confirmed/v1"
const relayWindowsRestartResourcesOfferDomain = "pawtalk/relay-capacity/windows-restart-resources-offer/v1"

func decodeRelayWindowsRestartResourcesOffer(raw []byte, nonce, runtime, sessionNonce,
	intentDigest, planDigest string, binding relayHostBinding, secret [32]byte) (
	relayWindowsTransferredResources, string, string, error) {
	var empty relayWindowsTransferredResources
	record, err := decodeRelayWindowsResourcesFrame(raw,
		[]string{"operation", "nonce", "runtimeInstanceID", "sessionNonce", "restartIntentDigest",
			"planDigest", "relayID", "relayGeneration", "stateBinding", "handles", "mac"},
		relayWindowsRestartResourcesResponseDomain, secret)
	if err != nil || relayCapacityString(record, "operation") != "capacity-restart-resources-result" ||
		relayCapacityString(record, "nonce") != nonce ||
		relayCapacityString(record, "runtimeInstanceID") != runtime ||
		relayCapacityString(record, "sessionNonce") != sessionNonce ||
		relayCapacityString(record, "restartIntentDigest") != intentDigest ||
		relayCapacityString(record, "planDigest") != planDigest ||
		relayCapacityString(record, "relayID") != binding.RelayID ||
		relayCapacityString(record, "relayGeneration") != binding.Generation ||
		!relayCapacityHex(relayCapacityString(record, "stateBinding"), false) {
		return empty, "", "", errRelayCapacityLifecycle
	}
	handles, ok := record["handles"].(map[string]any)
	if !ok || !relayCapacityFields(handles, []string{"payload", "broker", "checkpointPipe", "checkpointStage"}) {
		return empty, "", "", errRelayCapacityLifecycle
	}
	values := []*windows.Handle{&empty.payload, &empty.broker, &empty.checkpointPipe, &empty.checkpointStage}
	for index, field := range []string{"payload", "broker", "checkpointPipe", "checkpointStage"} {
		var valid bool
		*values[index], valid = relayWindowsResourceHandle(handles[field])
		if !valid {
			return relayWindowsTransferredResources{}, "", "", errRelayCapacityLifecycle
		}
		for prior := range index {
			if *values[index] == *values[prior] {
				return relayWindowsTransferredResources{}, "", "", errRelayCapacityLifecycle
			}
		}
	}
	return empty, relayCapacityString(record, "stateBinding"),
		relayCapacityDigest(relayWindowsRestartResourcesOfferDomain, raw), nil
}

// Host separately provisions and confirms fresh handles for the successor.
// No numeric offer handle is closed until its exact Host claim is confirmed.
func (session *relayWindowsOrdinaryAuthoritySession) claimRestartResources(ctx context.Context,
	store *membershipStore, launch *relayCapacityLaunchPlan, permit *windowsRelayCapacityRestartPermit,
	root, room string) (relayWindowsTransferredResources, string, error) {
	var empty relayWindowsTransferredResources
	if session == nil || session.client == nil || session.genesis != "" ||
		session.secret == [32]byte{} || store == nil || launch == nil ||
		permit == nil || !relayCapacityHex(permit.intentDigest, false) ||
		ctx == nil || ctx.Err() != nil || !session.client.discovery.current() {
		return empty, "", errRelayCapacityLifecycle
	}
	runtime := session.client.discovery.runtimeID
	sessionNonce := relayWindowsCapacityPlanSessionNonce(session.secret, runtime)
	planDigest := relayWindowsCapacityLaunchPlanDigest(launch, session.binding)
	if launch.runtime != runtime || launch.session != sessionNonce ||
		!relayCapacityHex(planDigest, false) {
		return empty, "", errRelayCapacityLifecycle
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil || random == [32]byte{} {
		return empty, "", errRelayCapacityLifecycle
	}
	nonce := hex.EncodeToString(random[:])
	if _, err := session.observeCapacityNonceMode(ctx, store, true); err != nil {
		return empty, "", errRelayCapacityLifecycle
	}
	request := map[string]any{"operation": "capacity-restart-resources", "nonce": nonce,
		"runtimeInstanceID": runtime, "sessionNonce": sessionNonce,
		"restartIntentDigest": permit.intentDigest, "planDigest": planDigest}
	wire, err := relayWindowsResourcesFrame(request, relayWindowsRestartResourcesRequestDomain, session.secret)
	if err != nil {
		return empty, "", errRelayCapacityLifecycle
	}
	reply, err := session.client.exchangeFrame(ctx, wire)
	if err != nil || ctx.Err() != nil || !session.client.discovery.current() {
		return empty, "", errRelayCapacityLifecycle
	}
	resources, stateBinding, offerDigest, err := decodeRelayWindowsRestartResourcesOffer(reply,
		nonce, runtime, sessionNonce, permit.intentDigest, planDigest, session.binding, session.secret)
	if err != nil || validateRelayWindowsTransferredResources(session, resources, root, room, stateBinding) != nil {
		return empty, "", errRelayCapacityLifecycle
	}
	claim := map[string]any{"operation": "capacity-restart-resources-claim", "nonce": nonce,
		"runtimeInstanceID": runtime, "sessionNonce": sessionNonce,
		"restartIntentDigest": permit.intentDigest, "planDigest": planDigest, "offerDigest": offerDigest}
	claimWire, err := relayWindowsResourcesFrame(claim, relayWindowsRestartResourcesClaimDomain, session.secret)
	if err != nil {
		return empty, "", errRelayCapacityLifecycle
	}
	for attempt := 0; attempt < 3 && ctx.Err() == nil; attempt++ {
		if _, err := session.observeCapacityNonceMode(ctx, store, true); err != nil {
			return empty, "", errRelayCapacityLifecycle
		}
		confirmedWire, exchangeErr := session.client.exchangeFrame(ctx, claimWire)
		if exchangeErr != nil || !session.client.discovery.current() {
			continue
		}
		confirmed, decodeErr := decodeRelayWindowsResourcesFrame(confirmedWire,
			[]string{"operation", "nonce", "runtimeInstanceID", "sessionNonce", "restartIntentDigest",
				"planDigest", "offerDigest", "mac"},
			relayWindowsRestartResourcesConfirmedDomain, session.secret)
		if decodeErr != nil || relayCapacityString(confirmed, "operation") != "capacity-restart-resources-confirmed" ||
			relayCapacityString(confirmed, "nonce") != nonce ||
			relayCapacityString(confirmed, "runtimeInstanceID") != runtime ||
			relayCapacityString(confirmed, "sessionNonce") != sessionNonce ||
			relayCapacityString(confirmed, "restartIntentDigest") != permit.intentDigest ||
			relayCapacityString(confirmed, "planDigest") != planDigest ||
			relayCapacityString(confirmed, "offerDigest") != offerDigest ||
			validateRelayWindowsTransferredResources(session, resources, root, room, stateBinding) != nil {
			return empty, "", errRelayCapacityLifecycle
		}
		return resources, stateBinding, nil
	}
	// An ambiguous claimed transfer requires controlled process recovery.
	// Host owns unclaimed cleanup. Do not close unproven numeric IDs.
	return empty, "", errRelayCapacityLifecycle
}
