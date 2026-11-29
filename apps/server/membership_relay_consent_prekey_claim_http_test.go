//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net/http"
	"strings"
	"testing"
	"time"
)

func exerciseRelaySiblingPreKeyClaim(t *testing.T, ctx context.Context, fixture *relayDirectRouteTestFixture,
	host *directConsentHostFixture, retained, sibling, excluded *relayAttachmentHTTPTestPeer, siblingDevice relayDirectRoutePairDevice,
	rosterHead, digest, anchorDigest string,
) {
	t.Helper()
	send := func(peer *relayAttachmentHTTPTestPeer, request map[string]any, code int, response any) {
		t.Helper()
		readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, request), code, response)
	}
	attemptID := strings.Repeat("c", 64)
	claim := map[string]any{"op": "claimConsentPreKey", "digest": digest, "attemptId": attemptID}
	send(sibling, claim, http.StatusForbidden, nil)
	send(excluded, claim, http.StatusForbidden, nil)
	send(retained, map[string]any{"op": "claimConsentPreKey", "digest": anchorDigest, "attemptId": attemptID}, http.StatusForbidden, nil)
	before := host.transitions
	var response struct{ Proof *relaySignalPreKeyProof }
	send(retained, claim, http.StatusOK, &response)
	if response.Proof != nil || host.transitions != before {
		t.Fatal("empty pool allocated a claim or returned a fallback")
	}

	key := directConsentTestDeviceKey(t, siblingDevice.DeviceID)
	ec := b64.EncodeToString(append([]byte{5}, bytes.Repeat([]byte{7}, 32)...))
	pq := b64.EncodeToString(append([]byte{8}, bytes.Repeat([]byte{7}, 1568)...))
	identityFrame, err := signatureFrame(relaySignalIdentityDomain, "1", siblingDevice.ProfileID, siblingDevice.DeviceID, rosterHead, ec)
	if err != nil {
		t.Fatal(err)
	}
	send(sibling, map[string]any{"op": "publishIdentity", "rosterHead": rosterHead,
		"signalPublicKey": ec, "signature": b64.EncodeToString(ed25519.Sign(key, identityFrame))}, http.StatusOK, nil)
	signalSignature := b64.EncodeToString(bytes.Repeat([]byte{7}, 64))
	proof := relaySignalPreKeyProof{
		Version: 1, RelayID: fixture.scope.RelayID, GenerationID: fixture.scope.GenerationID,
		ProfileID: siblingDevice.ProfileID, DeviceID: siblingDevice.DeviceID, RosterHead: rosterHead,
		ExpiresAtMS: fixture.now.Add(5 * time.Second).UnixMilli(), RegistrationID: 7, SignalPublicKey: ec,
		SignedPreKeyID: 7, SignedPreKeyPublic: ec, SignedPreKeySignature: signalSignature,
		ECPreKeyID: 7, ECPreKeyPublic: ec, PQPreKeyID: 17, PQPreKeyPublic: pq, PQPreKeySignature: signalSignature,
		Classification: "ordinary",
	}
	frame, err := relaySignalPreKeyFrame(proof)
	if err != nil {
		t.Fatal(err)
	}
	proof.Signature = b64.EncodeToString(ed25519.Sign(key, frame))
	send(sibling, map[string]any{"op": "publishPreKey", "proof": proof}, http.StatusOK, nil)
	before = host.transitions
	send(retained, claim, http.StatusOK, &response)
	if response.Proof == nil || *response.Proof != proof || host.transitions != before+2 {
		t.Fatal("fresh claim did not commit the exact signed ordinary pair")
	}
	before = host.transitions
	send(retained, claim, http.StatusOK, &response)
	if response.Proof == nil || *response.Proof != proof || host.transitions != before {
		t.Fatal("exact retry changed pair or advanced Host authority")
	}
	send(retained, map[string]any{"op": "claimConsentPreKey", "digest": digest,
		"attemptId": strings.Repeat("d", 64)}, http.StatusForbidden, nil)
	fence := fixture.store.relayEffectFence()
	fence.Lock()
	fixture.now = time.UnixMilli(proof.ExpiresAtMS)
	fence.Unlock()
	send(retained, claim, http.StatusOK, &response)
	if response.Proof != nil || host.transitions != before {
		t.Fatal("expired pair was returned or replaced")
	}
	send(sibling, map[string]any{"op": "invalidateDirectConsent", "digest": digest,
		"requestId": strings.Repeat("e", 64)}, http.StatusOK, nil)
	send(retained, claim, http.StatusForbidden, nil)
	var claims int
	if err := fixture.store.db.QueryRowContext(ctx, "SELECT count(*) FROM main.relay_consent_signal_prekey_claims").Scan(&claims); err != nil || claims != 1 {
		t.Fatalf("revocation resurrected or discarded spent ordinary allocation: count=%d, %v", claims, err)
	}
}
