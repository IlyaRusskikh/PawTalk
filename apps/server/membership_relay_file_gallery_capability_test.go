package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayFileGalleryClockScopeRetirement(t *testing.T) {
	publisher, _, _, fixture := newDirectConsentSessionTestFixture(t)
	scope := fixture.scope
	retired := scope
	retired.GenerationID = strings.Repeat("f", 64)
	if retired.GenerationID == scope.GenerationID {
		retired.GenerationID = strings.Repeat("e", 64)
	}
	err := publisher.gate.withCurrent(t.Context(), func(ctx context.Context, tx *sql.Tx) error {
		if err := ensureRelayFileGalleryCapabilitySchema(ctx, tx, scope); err != nil {
			return err
		}
		if err := observeRelayFileGalleryClock(ctx, tx, scope, 100); err != nil {
			return err
		}
		if err := observeRelayFileGalleryClock(ctx, tx, retired, 200); err != nil {
			return err
		}
		if err := ensureRelayFileGalleryCapabilitySchema(ctx, tx, scope); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM relay_file_gallery_clock`).Scan(&count); err != nil {
			return err
		}
		if count != 1 {
			t.Fatalf("unexpected retained scope count: %d", count)
		}
		if err := observeRelayFileGalleryClock(ctx, tx, scope, 99); !errors.Is(err, errRelayDirectRouteDenied) {
			t.Fatalf("qualified restart lost the surviving clock floor: %v", err)
		}
		return observeRelayFileGalleryClock(ctx, tx, scope, 100)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRelayFileGalleryCapabilitySignedTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	publisher, terms, _, fixture := newDirectConsentSessionTestFixture(t)
	gate := publisher.gate
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return ensureRelayFileGalleryCapabilitySchema(ctx, tx, fixture.scope)
	}); err != nil {
		t.Fatal(err)
	}
	first, second := terms.route.First, terms.route.Second
	if second.Device.ProfileID != fixture.permission.RecipientID {
		first, second = second, first
	}
	sibling := relayDirectRoutePairDevice{ProfileID: second.Device.ProfileID, DeviceID: fixture.sibling}
	offer := testDirectConsentOffer(t, publisher, terms)
	changeTestDirectConsentOffer(t, publisher, fixture, offer, strings.Repeat("d", 64))

	files, _ := openManagedAttachmentTestLease(t, t.TempDir(), fixture.scope)
	limits := relaypolicy.AttachmentLimits{MaxAttachmentBytes: 1024, MaxReservedBytes: 2048, MaxReservations: 2,
		MaxRetainedReservations: 4, MaxSenderReservedBytes: 1024, MaxSenderReservations: 1, MaxSenderRetained: 2, MaxTTL: time.Minute}
	attachments, err := newRelayAttachmentMailbox(gate, files, authorizeStoredRelayDirectRoute, limits)
	if err != nil {
		t.Fatal(err)
	}
	policy := &relayDirectConsentHTTPPolicy{limits: publisher.limits, maxOffers: 1, signalIdentity: true, fileGalleryCapability: true}
	mailbox := relayDeviceMailbox{gate: gate, authorize: authorizeStoredRelayDirectRoute, directConsent: policy, attachments: attachments}
	enabled := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	withoutStorage := mailbox
	withoutStorage.attachments = nil
	incomplete := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(withoutStorage, 4))
	disabledMailbox := mailbox
	disabledPolicy := *policy
	disabledPolicy.fileGalleryCapability = false
	disabledMailbox.directConsent = &disabledPolicy
	disabled := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(disabledMailbox, 4))

	open := func(dial func(context.Context) *relayAttachmentHTTPTestPeer, device relayDirectRoutePairDevice, supported bool, attachmentHeader string) *relayAttachmentHTTPTestPeer {
		t.Helper()
		peer := dial(ctx)
		base := &managedAttachmentTestFixture{relaySessionTestFixture: fixture.relaySessionTestFixture}
		headers := signInRelayAttachmentHTTPTestPeer(t, ctx, peer, base, device.ProfileID, device.DeviceID,
			relayDirectConsentSessionScopes, directConsentTestDeviceKey(t, device.DeviceID), attachmentHeader)
		want := ""
		if supported {
			want = "1"
		}
		if headers.Get(relayFileGalleryCapabilityHeader) != want || headers.Get("PawTalk-Read-Receipt-Capability") != "" {
			t.Fatalf("unexpected feature advertisement: %v", headers)
		}
		return peer
	}
	send := func(peer *relayAttachmentHTTPTestPeer, body map[string]any, status int, output any) {
		t.Helper()
		headers := readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, body), status, output)
		if headers.Get(relayFileGalleryCapabilityHeader) != "" {
			t.Fatal("gallery advertised outside an authenticated finish response")
		}
	}
	lookup := map[string]any{"op": "getFileGalleryCapability", "digest": offer.Digest}
	peer := open(incomplete, first.Device, false, "")
	send(peer, lookup, http.StatusForbidden, nil)
	gate.runtime.discardCredential(peer.credential)
	peer = open(disabled, first.Device, false, "1")
	send(peer, lookup, http.StatusForbidden, nil)
	gate.runtime.discardCredential(peer.credential)
	left, right, other := open(enabled, first.Device, true, "1"), open(enabled, second.Device, true, "1"), open(enabled, sibling, true, "1")
	send(left, lookup, http.StatusForbidden, nil)
	confirm := map[string]any{"op": "confirmDirectConsent", "digest": offer.Digest}
	send(left, confirm, http.StatusOK, nil)
	send(left, lookup, http.StatusForbidden, nil)
	send(right, confirm, http.StatusOK, nil)

	get := func(want *readReceiptCapabilityTestProof) {
		t.Helper()
		var result struct {
			Proof *readReceiptCapabilityTestProof
		}
		send(left, lookup, http.StatusOK, &result)
		if (result.Proof == nil) != (want == nil) || want != nil && *want != *result.Proof {
			t.Fatalf("gallery proof is not exact, current consent peer: got %+v want %+v", result.Proof, want)
		}
	}
	signalKey := b64.EncodeToString(append([]byte{5}, bytes.Repeat([]byte{4}, 32)...))
	fields := readReceiptCapabilityTestProof{Version: 1, Feature: relayFileGalleryCapabilityName,
		ProfileID: second.Device.ProfileID, DeviceID: second.Device.DeviceID, RosterHead: second.RosterHead,
		SignalPublicKey: signalKey, RelayID: fixture.scope.RelayID, GenerationID: fixture.scope.GenerationID,
		IssuedAtMS: fixture.now.UnixMilli(), ExpiresAtMS: fixture.now.Add(10 * time.Second).UnixMilli()}
	signer := directConsentTestDeviceKey(t, second.Device.DeviceID)
	signed := func(fields readReceiptCapabilityTestProof) readReceiptCapabilityTestProof {
		return signReadReceiptCapabilityTestProof(t, fields, signer)
	}
	publish := func(peer *relayAttachmentHTTPTestPeer, proof readReceiptCapabilityTestProof, status int) {
		t.Helper()
		send(peer, map[string]any{"op": "publishFileGalleryCapability", "proof": proof}, status, nil)
	}
	positive := signed(fields)
	get(nil)
	publish(right, positive, http.StatusForbidden) // No registered Signal identity yet.
	frame, err := signatureFrame(relaySignalIdentityDomain, "1", fields.ProfileID, fields.DeviceID, fields.RosterHead, signalKey)
	if err != nil {
		t.Fatal(err)
	}
	send(right, map[string]any{"op": "publishIdentity", "rosterHead": fields.RosterHead, "signalPublicKey": signalKey,
		"signature": b64.EncodeToString(ed25519.Sign(signer, frame))}, http.StatusOK, nil)
	publish(other, positive, http.StatusForbidden)
	wrongSignal := fields
	wrongSignal.SignalPublicKey = b64.EncodeToString(append([]byte{5}, bytes.Repeat([]byte{7}, 32)...))
	publish(right, signed(wrongSignal), http.StatusForbidden)
	receipt := fields
	receipt.Feature = relayReadReceiptCapabilityName
	publish(right, signed(receipt), http.StatusForbidden)
	publish(right, positive, http.StatusOK)
	publish(right, positive, http.StatusOK)
	get(&positive)
	send(other, lookup, http.StatusForbidden, nil)
	var count int
	if err := fixture.store.db.QueryRowContext(ctx, `SELECT count(*) FROM relay_read_receipt_capabilities`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("gallery changed read receipt storage: count=%d error=%v", count, err)
	}
	fence := fixture.store.relayEffectFence()
	fence.Lock()
	fixture.now = time.UnixMilli(positive.ExpiresAtMS)
	fence.Unlock()
	get(nil)
	fence.Lock()
	fixture.now = time.UnixMilli(positive.ExpiresAtMS - 1)
	fence.Unlock()
	send(left, lookup, http.StatusForbidden, nil)
	publish(right, positive, http.StatusForbidden)
	// Malformed request handling deliberately closes the TLS connection.
	send(left, map[string]any{"op": "getFileGalleryCapability", "digest": offer.Digest, "feature": relayFileGalleryCapabilityName},
		http.StatusForbidden, nil)
}
