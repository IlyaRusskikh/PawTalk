//go:build linux || windows

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestOwnDeviceContentTransportDefaultOff(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	fixture := newOwnDeviceRelayFixture(t, ctx, 8, false)
	fixture.base.gate.runtime.ownDeviceSync = true
	peer := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(fixture.mailbox, 8))(ctx)
	readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, map[string]any{
		"op": "begin", "profileId": fixture.permission.ProfileID,
		"deviceId": fixture.permission.SenderDevice, "rosterHead": fixture.permission.RosterHead,
		"scopes": relayOwnDeviceContentSend,
	}), http.StatusForbidden, nil)
}

func TestOwnDeviceContentHTTPSKeepsExistingOwnMailboxPrivate(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	fixture := newOwnDeviceRelayFixture(t, ctx, 20, true)
	gate, permission := fixture.base.gate, fixture.permission
	gate.runtime.ownDeviceSync, gate.runtime.ownDeviceContent = true, true
	key := relayPermanentOwnDevicePairKey{profile: permission.ProfileID,
		devices: [2]string{permission.SenderDevice, permission.RecipientDevice}}
	signers := [2]ed25519.PrivateKey{fixture.writer, fixture.replica}
	if key.devices[0] > key.devices[1] {
		key.devices[0], key.devices[1] = key.devices[1], key.devices[0]
		signers[0], signers[1] = signers[1], signers[0]
	}
	terms := relayPermanentOwnDeviceTerms{pair: key, category: relayOwnDeviceContentPurpose,
		rosterHead: permission.RosterHead, grant: permission.GrantID, nonce: strings.Repeat("d", 64),
		revisions: [2]int64{relayOwnDeviceContentRevisionFloor, relayOwnDeviceContentRevisionFloor},
		expiresMS: permission.ExpiresMS, confirmUntilMS: fixture.base.now.Add(30 * time.Second).UnixMilli()}
	digest, err := terms.digest(fixture.base.scope)
	if err != nil {
		t.Fatal(err)
	}
	var votes [2]string
	for i, device := range key.devices {
		frame, err := relayOwnDeviceContentConfirmationFrame(digest, device)
		if err != nil {
			t.Fatal(err)
		}
		votes[i] = b64.EncodeToString(ed25519.Sign(signers[i], frame))
	}
	if _, err := gate.change(ctx, strings.Repeat("9", 64), func(ctx context.Context, tx *sql.Tx) error {
		_, err := issueRelayOwnDeviceContentPair(ctx, tx, fixture.base.scope, fixture.base.now, terms,
			votes, strings.Repeat("9", 64))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	const contentRevision = relayOwnDeviceContentRevisionFloor + 1
	handler := newRelayMailboxHTTPHandler(fixture.mailbox, 12)
	dial := startRelayAttachmentHTTPTestServer(t, handler)
	open := func(key ed25519.PrivateKey, role relayRequestScope) *relayAttachmentHTTPTestPeer {
		t.Helper()
		peer := dial(ctx)
		signInRelayAttachmentHTTPTestPeer(t, ctx, peer, fixture.base, permission.ProfileID,
			publicKeyID(key.Public().(ed25519.PublicKey)), role, key, "")
		return peer
	}
	oldSend, oldReceive := open(fixture.writer, relayOwnDeviceSend), open(fixture.replica, relayOwnDeviceReceive)
	contentSend, contentReceive := open(fixture.writer, relayOwnDeviceContentSend), open(fixture.replica, relayOwnDeviceContentReceive)
	reverseSend, reverseReceive := open(fixture.replica, relayOwnDeviceContentSend), open(fixture.writer, relayOwnDeviceContentReceive)
	publishContentIdentity := func(peer *relayAttachmentHTTPTestPeer, signer ed25519.PrivateKey,
		scope relayRequestScope, marker byte) string {
		t.Helper()
		key := make([]byte, 33)
		key[0] = 5
		for i := 1; i < len(key); i++ {
			key[i] = marker
		}
		signal := base64.RawURLEncoding.EncodeToString(key)
		device := publicKeyID(signer.Public().(ed25519.PublicKey))
		frame, err := signatureFrame(relaySignalIdentityDomain, "1", permission.ProfileID, device,
			permission.RosterHead, signal)
		if err != nil {
			t.Fatal(err)
		}
		readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, map[string]any{
			"op": "publishOwnDeviceContentIdentity", "scopes": scope,
			"rosterHead": permission.RosterHead, "signalPublicKey": signal,
			"signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(signer, frame)),
		}), http.StatusOK, nil)
		return signal
	}
	writerSignal := publishContentIdentity(contentSend, fixture.writer, relayOwnDeviceContentSend, 6)
	replicaSignal := publishContentIdentity(contentReceive, fixture.replica, relayOwnDeviceContentReceive, 7)
	for _, check := range []struct {
		peer       *relayAttachmentHTTPTestPeer
		scope      relayRequestScope
		peerDevice string
		peerSignal string
	}{
		{contentSend, relayOwnDeviceContentSend, permission.RecipientDevice, replicaSignal},
		{contentReceive, relayOwnDeviceContentReceive, permission.SenderDevice, writerSignal},
	} {
		var observed relayOwnDeviceContentAuthorityReply
		readRelayAttachmentHTTPTestResponse(t, check.peer.post(t, ctx, map[string]any{
			"op": "lookupOwnDeviceContent", "scopes": check.scope,
			"senderDeviceId": permission.SenderDevice, "recipientDeviceId": permission.RecipientDevice,
		}), http.StatusOK, &observed)
		if observed.ApprovalDigest != digest || observed.ApprovalOperation != strings.Repeat("9", 64) ||
			observed.ApprovalRevision != contentRevision ||
			observed.PermissionRevisions != [2]int64{contentRevision, contentRevision} ||
			observed.RouteRevision != contentRevision || observed.RosterHead != permission.RosterHead ||
			observed.PeerSignalProof.DeviceID != check.peerDevice ||
			observed.PeerSignalProof.SignalPublicKey != check.peerSignal {
			t.Fatalf("content lookup did not bind exact pair approval: %+v", observed)
		}
	}
	readRelayAttachmentHTTPTestResponse(t, oldSend.post(t, ctx, map[string]any{
		"op": "lookupOwnDeviceContent", "scopes": relayOwnDeviceContentSend,
		"senderDeviceId": permission.SenderDevice, "recipientDeviceId": permission.RecipientDevice,
	}), http.StatusForbidden, nil)
	expiry := fixture.base.now.Add(40 * time.Second).UnixMilli()
	send := func(peer *relayAttachmentHTTPTestPeer, op, recipient, id, body string, revision int64, status int) string {
		t.Helper()
		var result struct {
			Sequence string `json:"sequence"`
		}
		readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, map[string]any{
			"op": op, "recipientId": permission.ProfileID, "recipientDeviceId": recipient,
			"envelopeId": id, "routeRevision": revision, "expiresAtMs": expiry,
			"ciphertext": base64.StdEncoding.EncodeToString([]byte(body)),
		}), status, &result)
		return result.Sequence
	}
	oldID, contentID := strings.Repeat("a", 64), strings.Repeat("b", 64)
	oldSequence := send(oldSend, "submitOwnDeviceSync", permission.RecipientDevice, oldID, "old", 1, http.StatusOK)
	contentSequence := send(contentSend, "submitOwnDeviceContent", permission.RecipientDevice, contentID,
		"content", contentRevision, http.StatusOK)
	if oldSequence == "" || contentSequence == "" || oldSequence == contentSequence {
		t.Fatal("two purposes collided")
	}
	if replay := send(contentSend, "submitOwnDeviceContent", permission.RecipientDevice, contentID,
		"content", contentRevision, http.StatusOK); replay != contentSequence {
		t.Fatal("content retry changed the exact broker sequence")
	}
	// The opposite direction may use the same logical ID as the old purpose.
	send(reverseSend, "submitOwnDeviceContent", permission.SenderDevice, oldID, "reverse", contentRevision, http.StatusOK)
	// The same direction may not reuse one logical ID across purposes.
	send(contentSend, "submitOwnDeviceContent", permission.RecipientDevice, oldID, "different", contentRevision, http.StatusForbidden)
	list := func(peer *relayAttachmentHTTPTestPeer, op, sender, want string, revision int64) {
		t.Helper()
		var page struct {
			Items []relayPendingEnvelope `json:"items"`
		}
		readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, map[string]any{
			"op": op, "senderDeviceId": sender, "routeRevision": revision, "cursor": nil,
		}), http.StatusOK, &page)
		if len(page.Items) != 1 || page.Items[0].EnvelopeID != want || page.Items[0].SenderDeviceID != sender {
			t.Fatalf("%s leaked a foreign purpose or direction: %+v", op, page.Items)
		}
	}
	list(oldReceive, "pendingOwnDeviceSync", permission.SenderDevice, oldID, 1)
	list(contentReceive, "pendingOwnDeviceContent", permission.SenderDevice, contentID, contentRevision)
	list(reverseReceive, "pendingOwnDeviceContent", permission.RecipientDevice, oldID, contentRevision)
	address := func(op, sender, id string, revision int64) map[string]any {
		return map[string]any{"op": op, "senderId": permission.ProfileID,
			"senderDeviceId": sender, "envelopeId": id, "routeRevision": revision}
	}
	readRelayAttachmentHTTPTestResponse(t, oldReceive.post(t, ctx,
		address("fetchOwnDeviceSync", permission.SenderDevice, contentID, 1)), http.StatusForbidden, nil)
	readRelayAttachmentHTTPTestResponse(t, contentReceive.post(t, ctx,
		address("fetchOwnDeviceContent", permission.SenderDevice, oldID, contentRevision)), http.StatusForbidden, nil)
	var delivered relayMailboxCiphertextReply
	readRelayAttachmentHTTPTestResponse(t, contentReceive.post(t, ctx,
		address("fetchOwnDeviceContent", permission.SenderDevice, contentID, contentRevision)), http.StatusOK, &delivered)
	if string(delivered.Ciphertext) != "content" {
		t.Fatalf("wrong content: %q", delivered.Ciphertext)
	}
	ack := address("acknowledgeOwnDeviceContent", permission.SenderDevice, contentID, contentRevision)
	hash := sha256.Sum256([]byte("content"))
	ack["digest"] = hex.EncodeToString(hash[:])
	readRelayAttachmentHTTPTestResponse(t, contentReceive.post(t, ctx, ack), http.StatusOK, nil)
	readRelayAttachmentHTTPTestResponse(t, contentReceive.post(t, ctx, ack), http.StatusOK, nil)
	readRelayAttachmentHTTPTestResponse(t, oldReceive.post(t, ctx, ack), http.StatusForbidden, nil)
	readRelayAttachmentHTTPTestResponse(t, contentReceive.post(t, ctx,
		address("fetchOwnDeviceContent", permission.SenderDevice, contentID, contentRevision)), http.StatusForbidden, nil)
	list(oldReceive, "pendingOwnDeviceSync", permission.SenderDevice, oldID, 1)
}

func TestOwnDeviceContentPurposeDoesNotReplaceSharedUnpin(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx, gate := t.Context(), fixture.gate
	gate.runtime.ownDeviceSync = true
	gate.runtime.ownDeviceContent = true // test-only opt-in; production default is false
	policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
	gate.operatorAccess = &policy
	friends := newTestMemberSigner(71)
	sibling := newTestMemberSigner(72).device
	proof := signTestRelayRoster(t, friends.root, friends.device, verifiedRelayRoster{}, fixture.clock, sibling)
	roster := verifiedTestRelayRoster(t, proof)
	key := relayPermanentOwnDevicePairKey{profile: roster.profileID,
		devices: [2]string{proof.Record.Devices[0].DeviceID, proof.Record.Devices[1].DeviceID}}
	signers := [2]ed25519.PrivateKey{friends.device, sibling}
	if publicKeyID(friends.device.Public().(ed25519.PublicKey)) != key.devices[0] {
		signers[0], signers[1] = signers[1], signers[0]
	}
	const grantID = "fixture-content-pair"
	stamp := fixture.clock
	if _, err := gate.change(ctx, strings.Repeat("1", 64), func(ctx context.Context, tx *sql.Tx) error {
		if err := relaypolicy.EnsureRelayOperatorSchema(ctx, tx); err != nil {
			return err
		}
		operator, err := fixture.runtime.store.relayOperatorBinding(ctx, tx, fixture.scope, fixture.member.DeviceID)
		if err != nil {
			return err
		}
		if _, _, err := relaypolicy.SetRelayOperatorScopes(ctx, tx, operator, 0, relayOperatorMutationScopes); err != nil {
			return err
		}
		if err := relaypolicy.IssueGrant(ctx, tx, stamp, policy, relaypolicy.GrantRequest{ID: grantID,
			ProfileID: key.profile, Source: relaypolicy.OperatorGrant, ExpiresAt: stamp.Add(5 * time.Minute)}); err != nil {
			return err
		}
		_, err = observeRelayRoster(ctx, tx, fixture.scope, key.profile, stamp, 15*time.Minute, 4, proof,
			func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
				return nil
			})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	until := fixture.clock.Add(30 * time.Second).UnixMilli()
	legacy := relayPermanentOwnDeviceTerms{pair: key, category: relayPermanentOwnDevicePairCategory,
		rosterHead: roster.head, grant: grantID, nonce: strings.Repeat("a", 64),
		expiresMS: fixture.clock.Add(3 * time.Minute).UnixMilli(), confirmUntilMS: until}
	content := legacy
	content.category = relayOwnDeviceContentPurpose
	content.nonce = strings.Repeat("b", 64)
	content.revisions = [2]int64{relayOwnDeviceContentRevisionFloor, relayOwnDeviceContentRevisionFloor}
	legacyDigest, err := legacy.digest(fixture.scope)
	if err != nil {
		t.Fatal(err)
	}
	contentDigest, err := content.digest(fixture.scope)
	if err != nil || contentDigest == legacyDigest {
		t.Fatalf("purpose digest: %s %v", contentDigest, err)
	}
	legacyVotes, contentVotes := [2]string{}, [2]string{}
	for i, device := range key.devices {
		frame, err := relayPermanentOwnDeviceConfirmationFrame(legacyDigest, device)
		if err != nil {
			t.Fatal(err)
		}
		legacyVotes[i] = b64.EncodeToString(ed25519.Sign(signers[i], frame))
		frame, err = relayOwnDeviceContentConfirmationFrame(contentDigest, device)
		if err != nil {
			t.Fatal(err)
		}
		contentVotes[i] = b64.EncodeToString(ed25519.Sign(signers[i], frame))
	}
	stamp = fixture.clock
	if _, err := gate.change(ctx, strings.Repeat("2", 64), func(ctx context.Context, tx *sql.Tx) error {
		_, err := issueRelayPermanentOwnDevicePair(ctx, tx, fixture.scope, stamp, legacy,
			legacyVotes, strings.Repeat("2", 64))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	stamp = fixture.clock
	if _, err := gate.change(ctx, strings.Repeat("3", 64), func(ctx context.Context, tx *sql.Tx) error {
		_, err := issueRelayOwnDeviceContentPair(ctx, tx, fixture.scope, stamp, content,
			contentVotes, strings.Repeat("3", 64))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := gate.authorityTransaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		for i, device := range key.devices {
			old, err := readRelayOwnDevicePermission(ctx, tx, fixture.scope, key.profile, device, key.devices[1-i])
			if err != nil || old.Content || old.Revision != 1 ||
				requireRelayPermanentOwnDevicePair(ctx, tx, fixture.scope, old) != nil {
				t.Fatalf("shared-unpin direction changed: %+v %v", old, err)
			}
			fresh, err := readRelayOwnDevicePermissionForPurpose(ctx, tx, fixture.scope,
				key.profile, device, key.devices[1-i], true)
			if err != nil || !fresh.Content || fresh.Revision != relayOwnDeviceContentRevisionFloor+1 ||
				requireRelayPermanentOwnDeviceContentPair(ctx, tx, fixture.scope, fresh, fixture.clock) != nil ||
				requireRelayPermanentOwnDevicePair(ctx, tx, fixture.scope, fresh) == nil {
				t.Fatalf("content direction crossed purpose: %+v %v", fresh, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	stamp = fixture.clock
	if _, err := gate.change(ctx, strings.Repeat("4", 64), func(ctx context.Context, tx *sql.Tx) error {
		_, err := revokeRelayOwnDeviceContentPair(ctx, tx, fixture.scope, key,
			[2]int64{relayOwnDeviceContentRevisionFloor + 1, relayOwnDeviceContentRevisionFloor + 1},
			contentDigest, strings.Repeat("4", 64), stamp)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := gate.authorityTransaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		old, err := readRelayOwnDevicePermission(ctx, tx, fixture.scope, key.profile, key.devices[0], key.devices[1])
		if err != nil || requireRelayPermanentOwnDevicePair(ctx, tx, fixture.scope, old) != nil {
			t.Fatal("content revoke changed shared-unpin", err)
		}
		fresh, err := readRelayOwnDevicePermissionForPurpose(ctx, tx, fixture.scope,
			key.profile, key.devices[0], key.devices[1], true)
		if err != nil || !fresh.Revoked || !errors.Is(requireRelayPermanentOwnDeviceContentPair(ctx, tx,
			fixture.scope, fresh, fixture.clock), errRelayDirectRouteDenied) {
			t.Fatalf("content revoke did not close the lane: %+v %v", fresh, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestOwnDeviceContentV2RequiresTwoRedeemedDeviceInvitations(t *testing.T) {
	ctx := t.Context()
	fixture := newOwnDeviceRelayFixture(t, ctx, 8, false)
	gate, permission := fixture.base.gate, fixture.permission
	gate.runtime.ownDeviceSync, gate.runtime.ownDeviceContent = true, true
	key := relayPermanentOwnDevicePairKey{profile: permission.ProfileID,
		devices: [2]string{permission.SenderDevice, permission.RecipientDevice}}
	signers := [2]ed25519.PrivateKey{fixture.writer, fixture.replica}
	if key.devices[0] > key.devices[1] {
		key.devices[0], key.devices[1] = key.devices[1], key.devices[0]
		signers[0], signers[1] = signers[1], signers[0]
	}
	grants := [2]string{strings.Repeat("a", 64), strings.Repeat("c", 64)}
	policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
	if _, err := gate.change(ctx, strings.Repeat("7", 64), func(ctx context.Context, tx *sql.Tx) error {
		if err := ensureRelayInvitations(ctx, tx); err != nil {
			return err
		}
		for i, device := range key.devices {
			record := relayInvitationRecord{relayInvitation: relayInvitation{ID: grants[i], ProfileID: key.profile,
				ExpiresMS:      fixture.base.now.Add(time.Minute).UnixMilli(),
				GrantExpiresMS: fixture.base.now.Add(5 * time.Minute).UnixMilli()},
				digest: strings.Repeat(string(rune('d'+i)), 64),
				issuer: relaypolicy.RelayOperatorBinding{Room: fixture.base.scope,
					EffectiveProfileID: key.profile, DeviceID: permission.SenderDevice}, issuerRevision: 1}
			if err := createRelayInvitation(ctx, tx, relayInvitationPolicy{
				maxStored: 16, maxOutstandingPerIssuer: 16}, record, fixture.base.now.UnixMilli()); err != nil {
				return err
			}
			if err := relaypolicy.IssueGrant(ctx, tx, fixture.base.now, policy, relaypolicy.GrantRequest{
				ID: grants[i], ProfileID: key.profile, Source: relaypolicy.OperatorGrant,
				ExpiresAt: fixture.base.now.Add(5 * time.Minute)}); err != nil {
				return err
			}
			if err := finishRelayInvitation(ctx, tx, fixture.base.scope, grants[i], relayInvitationRedeemed, device); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	terms := relayPermanentOwnDeviceTerms{pair: key, category: relayOwnDeviceContentPurposeV2,
		rosterHead: permission.RosterHead, grants: grants, nonce: strings.Repeat("e", 64),
		revisions: [2]int64{relayOwnDeviceContentRevisionFloor, relayOwnDeviceContentRevisionFloor},
		expiresMS: permission.ExpiresMS, confirmUntilMS: fixture.base.now.Add(30 * time.Second).UnixMilli()}
	digest, err := terms.digest(fixture.base.scope)
	if err != nil {
		t.Fatal(err)
	}
	var votes [2]string
	for i, device := range key.devices {
		frame, err := relayOwnDeviceContentConfirmationFrameVersion(digest, device, true)
		if err != nil {
			t.Fatal(err)
		}
		votes[i] = b64.EncodeToString(ed25519.Sign(signers[i], frame))
	}
	if err := gate.authorityTransaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, err := issueRelayOwnDeviceContentPair(ctx, tx, fixture.base.scope, fixture.base.now,
			terms, [2]string{votes[0], ""}, strings.Repeat("f", 64))
		return err
	}); err == nil {
		t.Fatal("one confirmation opened the v2 content pair")
	}
	if _, err := gate.change(ctx, strings.Repeat("8", 64), func(ctx context.Context, tx *sql.Tx) error {
		_, err := issueRelayOwnDeviceContentPair(ctx, tx, fixture.base.scope, fixture.base.now,
			terms, votes, strings.Repeat("8", 64))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := gate.authorityTransaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		pair, err := readRelayOwnDeviceContentPair(ctx, tx, fixture.base.scope, key)
		if err != nil || pair.permissions[0].GrantID != grants[0] || pair.permissions[1].GrantID != grants[1] {
			t.Fatalf("v2 changed directional grants: %+v %v", pair, err)
		}
		for i, direction := range pair.permissions {
			if err := requireRelayPermanentOwnDeviceContentPair(ctx, tx, fixture.base.scope,
				direction, fixture.base.now); err != nil {
				t.Fatalf("direction %d unavailable: %v", i, err)
			}
			if relayOwnDeviceContentInvitationBound(ctx, tx, fixture.base.scope, key, i, grants[1-i]) == nil {
				t.Fatal("foreign device invitation accepted")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := gate.change(ctx, strings.Repeat("9", 64), func(ctx context.Context, tx *sql.Tx) error {
		_, err := relaypolicy.RevokeGrantLineage(ctx, tx, fixture.base.now, grants[1])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := gate.authorityTransaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		for i, device := range key.devices {
			permission, err := readRelayOwnDevicePermissionForPurpose(ctx, tx, fixture.base.scope,
				key.profile, device, key.devices[1-i], true)
			if err != nil || requireRelayPermanentOwnDeviceContentPair(ctx, tx, fixture.base.scope,
				permission, fixture.base.now) == nil {
				t.Fatalf("revoked second grant left direction %d open: %v", i, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
