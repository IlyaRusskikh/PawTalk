//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// Keep the actual wire fields and client framing in the fixture so a server
// parser change cannot silently alter what the compatibility test signs.
type readReceiptCapabilityTestProof struct {
	Version         int    `json:"version"`
	Feature         string `json:"feature"`
	ProfileID       string `json:"profileId"`
	DeviceID        string `json:"deviceId"`
	RosterHead      string `json:"rosterHead"`
	SignalPublicKey string `json:"signalPublicKey"`
	RelayID         string `json:"relayId"`
	GenerationID    string `json:"generationId"`
	IssuedAtMS      int64  `json:"issuedAtMs"`
	ExpiresAtMS     int64  `json:"expiresAtMs"`
	Signature       string `json:"signature"`
}

func signReadReceiptCapabilityTestProof(t *testing.T, proof readReceiptCapabilityTestProof, signer ed25519.PrivateKey) readReceiptCapabilityTestProof {
	t.Helper()
	frame, err := signatureFrame("pawtalk-friends-device-capability-v1", strconv.Itoa(proof.Version), proof.Feature,
		proof.ProfileID, proof.DeviceID, proof.RosterHead, proof.SignalPublicKey, proof.RelayID, proof.GenerationID,
		strconv.FormatInt(proof.IssuedAtMS, 10), strconv.FormatInt(proof.ExpiresAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	proof.Signature = b64.EncodeToString(ed25519.Sign(signer, frame))
	return proof
}

func TestRelayReadReceiptCapabilitySignedTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	publisher, terms, host, fixture := newDirectConsentSessionTestFixture(t)
	sender, recipient := terms.route.First, terms.route.Second
	if recipient.Device.ProfileID != fixture.permission.RecipientID {
		sender, recipient = recipient, sender
	}
	sibling := relayDirectRoutePairDevice{ProfileID: recipient.Device.ProfileID, DeviceID: fixture.sibling}

	offer := testDirectConsentOffer(t, publisher, terms)
	changeTestDirectConsentOffer(t, publisher, fixture, offer, strings.Repeat("d", 64))
	mailbox := relayDeviceMailbox{gate: publisher.gate, authorize: authorizeStoredRelayDirectRoute,
		directConsent: &relayDirectConsentHTTPPolicy{limits: publisher.limits, maxOffers: 1, signalIdentity: true}}
	disabledDial := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	enabledPolicy := *mailbox.directConsent
	enabledPolicy.readReceiptCapability = true
	mailbox.directConsent = &enabledPolicy
	enabledDial := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))

	open := func(dial func(context.Context) *relayAttachmentHTTPTestPeer, device relayDirectRoutePairDevice,
		scopes relayRequestScope, supported bool,
	) *relayAttachmentHTTPTestPeer {
		t.Helper()
		peer := dial(ctx)
		base := &managedAttachmentTestFixture{relaySessionTestFixture: fixture.relaySessionTestFixture}
		headers := signInRelayAttachmentHTTPTestPeer(t, ctx, peer, base, device.ProfileID, device.DeviceID,
			scopes, directConsentTestDeviceKey(t, device.DeviceID), "")
		want := ""
		if supported {
			want = "1"
		}
		if got := headers.Get("PawTalk-Read-Receipt-Capability"); got != want {
			t.Fatalf("read receipt capability = %q, want %q", got, want)
		}
		if got := headers.Get("PawTalk-Consent-Signal-Identity"); got != "1" {
			t.Fatal("read receipt negotiation changed the independent Signal identity capability")
		}
		return peer
	}
	send := func(peer *relayAttachmentHTTPTestPeer, request map[string]any, code int, value any) {
		t.Helper()
		headers := readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, request), code, value)
		if headers.Get("PawTalk-Read-Receipt-Capability") != "" {
			t.Fatal("mailbox advertised the capability outside authenticated session establishment")
		}
	}
	signed := func(device relayDirectRoutePairDevice, roster string, marker byte, duration time.Duration) readReceiptCapabilityTestProof {
		t.Helper()
		return signReadReceiptCapabilityTestProof(t, readReceiptCapabilityTestProof{
			Version: 1, Feature: "friends-read-receipt-v1",
			ProfileID: device.ProfileID, DeviceID: device.DeviceID, RosterHead: roster,
			SignalPublicKey: b64.EncodeToString(append([]byte{5}, bytes.Repeat([]byte{marker}, 32)...)),
			RelayID:         fixture.scope.RelayID, GenerationID: fixture.scope.GenerationID,
			IssuedAtMS: fixture.now.UnixMilli(), ExpiresAtMS: fixture.now.Add(duration).UnixMilli(),
		}, directConsentTestDeviceKey(t, device.DeviceID))
	}
	proofRequest := func(proof readReceiptCapabilityTestProof) map[string]any {
		return map[string]any{"op": "publishReadReceiptCapability", "proof": proof}
	}
	lookup := map[string]any{"op": "getReadReceiptCapability", "digest": offer.Digest}
	get := func(peer *relayAttachmentHTTPTestPeer, want *readReceiptCapabilityTestProof) {
		t.Helper()
		var response map[string]*readReceiptCapabilityTestProof
		send(peer, lookup, http.StatusOK, &response)
		proof, present := response["proof"]
		if !present || len(response) != 1 || (proof == nil) != (want == nil) || proof != nil && *proof != *want {
			t.Fatalf("unexpected exact peer capability response: got proof=%+v, want %+v", proof, want)
		}
	}

	senderProof := signed(sender.Device, sender.RosterHead, 1, 40*time.Second)
	recipientProof := signed(recipient.Device, recipient.RosterHead, 2, 20*time.Second)
	siblingProof := signed(sibling, recipient.RosterHead, 3, 30*time.Second)
	legacy := open(disabledDial, sender.Device, relayDirectConsentSessionScopes, false)
	send(legacy, lookup, http.StatusForbidden, nil)
	send(legacy, proofRequest(senderProof), http.StatusForbidden, nil)
	publisher.gate.runtime.discardCredential(legacy.credential)
	limited := open(enabledDial, sender.Device, relayDirectReceive, true)
	send(limited, lookup, http.StatusForbidden, nil)
	publisher.gate.runtime.discardCredential(limited.credential)
	from := open(enabledDial, sender.Device, relayDirectConsentSessionScopes, true)
	to := open(enabledDial, recipient.Device, relayDirectConsentSessionScopes, true)
	other := open(enabledDial, sibling, relayDirectConsentSessionScopes, true)

	send(from, lookup, http.StatusForbidden, nil)
	confirm := map[string]any{"op": "confirmDirectConsent", "digest": offer.Digest}
	var confirmation struct{ Committed bool }
	send(from, confirm, http.StatusOK, &confirmation)
	if confirmation.Committed {
		t.Fatal("one participant activated the consent")
	}
	send(from, lookup, http.StatusForbidden, nil)
	send(to, confirm, http.StatusOK, &confirmation)
	if !confirmation.Committed {
		t.Fatal("two exact participants did not activate the consent")
	}
	get(from, nil)
	get(to, nil)

	badSignature := recipientProof
	badSignature.Signature = senderProof.Signature
	send(to, proofRequest(badSignature), http.StatusForbidden, nil)
	wrongGeneration := recipientProof
	wrongGeneration.GenerationID = strings.Repeat("f", 64)
	wrongGeneration = signReadReceiptCapabilityTestProof(t, wrongGeneration, directConsentTestDeviceKey(t, recipient.Device.DeviceID))
	send(to, proofRequest(wrongGeneration), http.StatusForbidden, nil)
	future := recipientProof
	future.IssuedAtMS++
	future = signReadReceiptCapabilityTestProof(t, future, directConsentTestDeviceKey(t, recipient.Device.DeviceID))
	send(to, proofRequest(future), http.StatusForbidden, nil)
	send(from, proofRequest(recipientProof), http.StatusForbidden, nil)
	send(other, proofRequest(recipientProof), http.StatusForbidden, nil)

	send(from, proofRequest(senderProof), http.StatusOK, nil)
	send(other, proofRequest(siblingProof), http.StatusOK, nil)
	get(from, nil) // A capable sibling does not speak for the consent's recipient.
	send(to, proofRequest(recipientProof), http.StatusOK, nil)
	beforeLookup := host.transitions
	get(from, &recipientProof)
	get(to, &senderProof)
	send(other, lookup, http.StatusForbidden, nil)
	send(from, map[string]any{"op": "getReadReceiptCapability", "digest": strings.Repeat("f", 64)}, http.StatusForbidden, nil)
	if host.transitions != beforeLookup {
		t.Fatal("capability lookup mutated Host authority")
	}

	fence := fixture.store.relayEffectFence()
	fence.Lock()
	fixture.now = fixture.now.Add(time.Millisecond)
	fence.Unlock()
	renewedSender := signed(sender.Device, sender.RosterHead, 1, 10*time.Second)
	send(from, proofRequest(renewedSender), http.StatusOK, nil)
	send(from, proofRequest(renewedSender), http.StatusOK, nil)
	send(from, proofRequest(senderProof), http.StatusForbidden, nil)
	get(to, &renewedSender)
	fence.Lock()
	fixture.now = time.UnixMilli(recipientProof.ExpiresAtMS)
	fence.Unlock()
	get(from, nil)
	get(to, nil)
	send(from, proofRequest(senderProof), http.StatusForbidden, nil)
	send(to, proofRequest(recipientProof), http.StatusForbidden, nil)

	signer, siblingSigner := newTestMemberSigner(72), newTestMemberSigner(73)
	if _, err := publisher.gate.change(ctx, strings.Repeat("e", 64), func(ctx context.Context, tx *sql.Tx) error {
		prior, err := loadRelayRoster(ctx, tx, fixture.scope, recipient.Device.ProfileID)
		if err != nil {
			return err
		}
		next := signTestRelayRoster(t, signer.root, signer.device, prior.verifiedRelayRoster, fixture.now, siblingSigner.device)
		decision, err := observeRelayRoster(ctx, tx, fixture.scope, recipient.Device.ProfileID, fixture.now, 15*time.Minute, 4, next,
			func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
				return nil
			})
		if err != nil || decision != relayRosterAccepted {
			t.Fatalf("publish signed successor roster: decision=%q, err=%v", decision, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	send(from, lookup, http.StatusForbidden, nil)
	newSession := open(enabledDial, recipient.Device, relayDirectConsentSessionScopes, true)
	send(newSession, lookup, http.StatusForbidden, nil)
	staleHead := signed(recipient.Device, recipient.RosterHead, 2, 20*time.Second)
	send(newSession, proofRequest(staleHead), http.StatusForbidden, nil)
}
