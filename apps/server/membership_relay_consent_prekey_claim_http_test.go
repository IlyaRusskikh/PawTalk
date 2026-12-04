//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestTemporarySiblingPreKeyAttemptMatchesNativeJSON(t *testing.T) {
	id := func(digit string) string { return strings.Repeat(digit, 64) }
	got, err := temporarySiblingPreKeyAttempt(relaypolicy.FriendCodeScope{RelayID: id("1"), GenerationID: id("2")},
		relayDirectRoutePairDevice{id("3"), id("4")}, relayDirectRoutePairDevice{id("5"), id("6")}, id("7"))
	// SHA-256 of JSON.stringify(['pawtalk-temporary-sibling-prekey-claim-v1', ...fields]).
	if err != nil || got != "128c5064df44ff53f2ffbd75ccce1b5dcfc7ef2674024fac88b1f00879b22097" {
		t.Fatalf("native attempt digest mismatch: %s (%v)", got, err)
	}
}

func exerciseRelaySiblingPreKeyClaim(t *testing.T, ctx context.Context, fixture *relayDirectRouteTestFixture,
	host *directConsentHostFixture, retained, sibling, excluded *relayAttachmentHTTPTestPeer, siblingDevice relayDirectRoutePairDevice,
	rosterHead, digest, anchorDigest, attemptID string, recoverReceipt bool, afterReceipt func([]byte),
) {
	t.Helper()
	send := func(peer *relayAttachmentHTTPTestPeer, request map[string]any, code int, response any) {
		t.Helper()
		readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, request), code, response)
	}
	claim := map[string]any{"op": "claimConsentPreKey", "digest": digest, "attemptId": attemptID}
	readReceipt := map[string]any{"op": "getConsentReceipt", "digest": digest}
	receipt := []byte{2, 4, 6, 8}
	publishReceipt := map[string]any{"op": "publishConsentReceipt", "digest": digest, "ciphertext": base64.StdEncoding.EncodeToString(receipt)}
	send(retained, readReceipt, http.StatusForbidden, nil)
	send(sibling, publishReceipt, http.StatusForbidden, nil)
	send(sibling, claim, http.StatusForbidden, nil)
	send(excluded, claim, http.StatusForbidden, nil)
	send(retained, map[string]any{"op": "claimConsentPreKey", "digest": anchorDigest, "attemptId": attemptID}, http.StatusForbidden, nil)
	before := host.transitions
	var response struct{ Proof *relaySignalPreKeyProof }
	send(retained, claim, http.StatusOK, &response)
	if response.Proof != nil || host.transitions != before {
		t.Fatal("empty pool allocated a claim or returned a fallback")
	}

	proof := publishTestSignedConsentPreKey(t, ctx, fixture, sibling, siblingDevice, rosterHead)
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
	headers := readRelayAttachmentHTTPTestResponse(t, retained.post(t, ctx, claim), http.StatusOK, &response)
	if response.Proof != nil || host.transitions != before || len(headers.Values("PawTalk-Consent-PreKey-Expired")) != 0 {
		t.Fatal("expired pair was returned or replaced")
	}
	if recoverReceipt {
		var recovered struct{ Ciphertext []byte }
		send(retained, readReceipt, http.StatusOK, &recovered)
		if recovered.Ciphertext != nil || host.transitions != before {
			t.Fatal("missing receipt changed authority or returned ciphertext")
		}
		send(sibling, readReceipt, http.StatusForbidden, nil)
		send(excluded, readReceipt, http.StatusForbidden, nil)
		send(retained, publishReceipt, http.StatusForbidden, nil)
		send(excluded, publishReceipt, http.StatusForbidden, nil)
		send(sibling, map[string]any{"op": "publishConsentReceipt", "digest": digest, "ciphertext": "Ag=="}, http.StatusForbidden, nil)
		send(sibling, map[string]any{"op": "publishConsentReceipt", "digest": digest,
			"ciphertext": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 1025))}, http.StatusForbidden, nil)
		var acknowledgement struct{ OK bool }
		send(sibling, publishReceipt, http.StatusOK, &acknowledgement)
		if !acknowledgement.OK || host.transitions != before+2 {
			t.Fatal("exact recipient did not durably publish once")
		}
		send(sibling, publishReceipt, http.StatusOK, nil)
		send(sibling, map[string]any{"op": "publishConsentReceipt", "digest": digest, "ciphertext": "AgQ="}, http.StatusForbidden, nil)
		send(retained, readReceipt, http.StatusOK, &recovered)
		if !bytes.Equal(recovered.Ciphertext, receipt) || host.transitions != before+2 {
			t.Fatal("read or retry changed the original ciphertext or Host authority")
		}
		if afterReceipt != nil {
			afterReceipt(receipt)
			return
		}
	} else {
		send(retained, readReceipt, http.StatusForbidden, nil)
		send(sibling, publishReceipt, http.StatusForbidden, nil)
	}
	send(sibling, map[string]any{"op": "invalidateDirectConsent", "digest": digest,
		"requestId": strings.Repeat("e", 64)}, http.StatusOK, nil)
	send(retained, claim, http.StatusForbidden, nil)
	send(retained, readReceipt, http.StatusForbidden, nil)
	send(sibling, publishReceipt, http.StatusForbidden, nil)
	// A syntactically rejected frame closes its connection. Do this last.
	send(sibling, map[string]any{"op": "publishConsentReceipt", "digest": digest, "ciphertext": "Ag==", "attemptId": attemptID}, http.StatusForbidden, nil)
	var claims int
	if err := fixture.store.db.QueryRowContext(ctx, "SELECT count(*) FROM main.relay_consent_signal_prekey_claims").Scan(&claims); err != nil || claims != 1 {
		t.Fatalf("revocation resurrected or discarded spent ordinary allocation: count=%d, %v", claims, err)
	}
}

func publishTestSignedConsentPreKey(t *testing.T, ctx context.Context, fixture *relayDirectRouteTestFixture,
	sibling *relayAttachmentHTTPTestPeer, siblingDevice relayDirectRoutePairDevice, rosterHead string,
) relaySignalPreKeyProof {
	t.Helper()
	return publishSignedConsentPreKey(t, ctx, sibling, directConsentTestDeviceKey(t, siblingDevice.DeviceID),
		fixture.scope, siblingDevice, rosterHead, fixture.now.Add(5*time.Second), 7)
}

func publishSignedConsentPreKey(t *testing.T, ctx context.Context, sibling *relayAttachmentHTTPTestPeer, key ed25519.PrivateKey,
	scope relaypolicy.FriendCodeScope, device relayDirectRoutePairDevice, rosterHead string, expiresAt time.Time, preKeyID uint32,
) relaySignalPreKeyProof {
	t.Helper()
	ec := b64.EncodeToString(append([]byte{5}, bytes.Repeat([]byte{7}, 32)...))
	pq := b64.EncodeToString(append([]byte{8}, bytes.Repeat([]byte{7}, 1568)...))
	identityFrame, err := signatureFrame(relaySignalIdentityDomain, "1", device.ProfileID, device.DeviceID, rosterHead, ec)
	if err != nil {
		t.Fatal(err)
	}
	readRelayAttachmentHTTPTestResponse(t, sibling.post(t, ctx, map[string]any{"op": "publishIdentity", "rosterHead": rosterHead,
		"signalPublicKey": ec, "signature": b64.EncodeToString(ed25519.Sign(key, identityFrame))}), http.StatusOK, nil)
	signalSignature := b64.EncodeToString(bytes.Repeat([]byte{7}, 64))
	proof := relaySignalPreKeyProof{
		Version: 1, RelayID: scope.RelayID, GenerationID: scope.GenerationID,
		ProfileID: device.ProfileID, DeviceID: device.DeviceID, RosterHead: rosterHead,
		ExpiresAtMS: expiresAt.UnixMilli(), RegistrationID: 7, SignalPublicKey: ec,
		SignedPreKeyID: 7, SignedPreKeyPublic: ec, SignedPreKeySignature: signalSignature,
		ECPreKeyID: preKeyID, ECPreKeyPublic: ec, PQPreKeyID: preKeyID + 10, PQPreKeyPublic: pq, PQPreKeySignature: signalSignature,
		Classification: "ordinary",
	}
	frame, err := relaySignalPreKeyFrame(proof)
	if err != nil {
		t.Fatal(err)
	}
	proof.Signature = b64.EncodeToString(ed25519.Sign(key, frame))
	readRelayAttachmentHTTPTestResponse(t, sibling.post(t, ctx, map[string]any{"op": "publishPreKey", "proof": proof}), http.StatusOK, nil)
	return proof
}
