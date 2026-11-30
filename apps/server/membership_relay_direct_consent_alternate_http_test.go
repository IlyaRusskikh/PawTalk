//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayAlternateConsentSignedTLS(t *testing.T) {
	for _, scenario := range []string{"offline", "signed-removal", "revoke-between-halves", "expired-one-half", "expired-pending"} {
		t.Run(scenario, func(t *testing.T) { exerciseRelayAlternateConsentTLS(t, scenario) })
	}
}

func exerciseRelayAlternateConsentTLS(t *testing.T, scenario string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	publisher, anchor, _, fixture := newDirectConsentSessionTestFixture(t)
	publisher.limits.maxPairs = 2
	offer := testDirectConsentOffer(t, publisher, anchor)
	changeTestDirectConsentOffer(t, publisher, fixture, offer, strings.Repeat("4", 64))
	retained, original := anchor.route.First, anchor.route.Second
	if original.Device.ProfileID != fixture.permission.RecipientID {
		retained, original = original, retained
	}
	target := relayDirectRoutePairDevice{ProfileID: original.Device.ProfileID, DeviceID: fixture.sibling}
	if scenario == "signed-removal" {
		authorize := publisher.gate.runtime.authorize
		publisher.gate.runtime.authorize = func(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
			claim relaySessionClaim, required relayRequestScope, now time.Time,
		) (relaySessionAuthority, error) {
			if claim.ProfileID == target.ProfileID && claim.DeviceID == target.DeviceID {
				result, err := authorize(ctx, tx, scope, claim, required&^relayRequestReceive, now)
				result.Allowed |= required & relayRequestReceive
				return result, err
			}
			return authorize(ctx, tx, scope, claim, required, now)
		}
	}
	broker := &relaySignalElectronTestBroker{slots: make(map[string]*relayFriendRequestTestBroker)}
	mailbox := relayDeviceMailbox{gate: publisher.gate, broker: broker,
		authorize: authorizeConsentManagedRelayDirectRoute(publisher.limits.policy), maxTTL: time.Minute,
		limits:        relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 2},
		signalPreKeys: &relaySignalPreKeyPolicy{maxTotal: 2, maxPerDevice: 2},
		directConsent: &relayDirectConsentHTTPPolicy{limits: publisher.limits, maxOffers: 4}}
	withoutAlternate := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	enabled := *mailbox.directConsent
	enabled.sibling = &relaySiblingConsentHTTPPolicy{maxCollections: 2, collectionTTL: 5 * time.Second}
	enabled.consentPreKey, enabled.consentReceipt = true, true
	mailbox.directConsent = &enabled
	dial := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	open := func(dial func(context.Context) *relayAttachmentHTTPTestPeer, device relayDirectRoutePairDevice, capability string) *relayAttachmentHTTPTestPeer {
		t.Helper()
		peer := dial(ctx)
		base := &managedAttachmentTestFixture{relaySessionTestFixture: fixture.relaySessionTestFixture}
		scopes := relayDirectConsentSessionScopes
		if scenario == "signed-removal" && device == target {
			scopes |= relayRequestReceive
		}
		headers := signInRelayAttachmentHTTPTestPeer(t, ctx, peer, base, device.ProfileID, device.DeviceID, scopes,
			directConsentTestDeviceKey(t, device.DeviceID), "")
		if got := headers.Get("PawTalk-Alternate-Consent"); got != capability {
			t.Fatalf("alternate consent capability = %q, want %q", got, capability)
		}
		if got := headers.Get("PawTalk-Alternate-Consent-Lookup"); got != capability {
			t.Fatalf("alternate lookup capability = %q, want %q", got, capability)
		}
		if got := headers.Get("PawTalk-Alternate-Consent-Roster"); got != capability {
			t.Fatalf("alternate roster capability = %q, want %q", got, capability)
		}
		return peer
	}
	send := func(peer *relayAttachmentHTTPTestPeer, request map[string]any, code int, result any) {
		t.Helper()
		readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, request), code, result)
	}
	confirm := func(peer *relayAttachmentHTTPTestPeer, request map[string]any, want bool) {
		t.Helper()
		var result map[string]bool
		send(peer, request, http.StatusOK, &result)
		if result["committed"] != want || len(result) != 1 {
			t.Fatalf("confirmation = %v, want committed=%t", result, want)
		}
	}
	routeStatus := func(digest string, sender *relayAttachmentHTTPTestPeer, active bool) {
		t.Helper()
		var status relayDirectConsentHTTPStatus
		send(sender, map[string]any{"op": "lookupDirectConsent", "digest": digest}, http.StatusOK, &status)
		if status.Active != active || active && (status.SendRevision != 1 || status.ReceiveRevision != 1) {
			t.Fatalf("route lookup = %+v, want active=%t on first revision", status, active)
		}
	}

	originalPeer := open(dial, original.Device, "1")
	sender := open(dial, retained.Device, "1")
	oldConfirm := map[string]any{"op": "confirmDirectConsent", "digest": offer.Digest}
	confirm(sender, oldConfirm, false)
	confirm(originalPeer, oldConfirm, true)
	routeStatus(offer.Digest, sender, true)
	discover := map[string]any{"op": "getAlternateConsentRoster", "digest": offer.Digest,
		"knownRevision": 1, "knownHead": original.RosterHead}
	// The reverse side's roster contains only its original device, so it
	// supplies no candidate even while both original sessions are live.
	send(originalPeer, map[string]any{"op": "getAlternateConsentRoster", "digest": offer.Digest,
		"knownRevision": 1, "knownHead": retained.RosterHead}, http.StatusForbidden, nil)

	oldAttempt := strings.Repeat("3", 64)
	oldReceipt := []byte{2, 4, 6, 8}
	oldClaim := relaypolicy.ConsentSignalPreKeyClaim{
		ConsentDigest: offer.Digest, AttemptID: oldAttempt, ConsentExpiresAtMS: anchor.route.ExpiresAtMS,
		RequesterID: retained.Device.ProfileID, RequesterDeviceID: retained.Device.DeviceID,
		RequesterGrantID: retained.GrantID, RequesterRosterHead: retained.RosterHead,
		RecipientID: original.Device.ProfileID, RecipientDeviceID: original.Device.DeviceID,
		RecipientGrantID: original.GrantID, RecipientRosterHead: original.RosterHead,
	}
	if _, err := publisher.gate.change(ctx, strings.Repeat("5", 64), func(ctx context.Context, tx *sql.Tx) error {
		// Seed original evidence under the Host fence. These bytes represent an
		// opaque saved receipt, rather than a real Signal transcript.
		_, err := relaypolicy.RecordSignalPreKey(ctx, tx, fixture.scope, fixture.now, relaypolicy.SignalPreKeyPublication{
			ProfileID: original.Device.ProfileID, DeviceID: original.Device.DeviceID, RosterHead: original.RosterHead,
			GrantID: original.GrantID, ECPreKeyID: 7, PQPreKeyID: 17, ExpiresAtMS: fixture.now.Add(20 * time.Second).UnixMilli(),
			Proof: "{}",
		}, 2, 2)
		if err != nil {
			return err
		}
		allocation, err := relaypolicy.ClaimConsentSignalPreKey(ctx, tx, fixture.scope, fixture.now, oldClaim)
		if err != nil || !allocation.Inserted {
			t.Fatalf("seed exact original prekey allocation: %+v, %v", allocation, err)
		}
		_, _, err = relaypolicy.StoreConsentSignalReceipt(ctx, tx, fixture.scope, offer.Digest, oldReceipt, anchor.route.ExpiresAtMS)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	oldPacket := []byte("opaque packet addressed only to original device")
	oldEnvelope := strings.Repeat("7", 64)
	send(sender, map[string]any{"op": "submit", "recipientId": original.Device.ProfileID, "recipientDeviceId": original.Device.DeviceID,
		"envelopeId": oldEnvelope, "expiresAtMs": fixture.now.Add(15 * time.Second).UnixMilli(),
		"ciphertext": base64.StdEncoding.EncodeToString(oldPacket)}, http.StatusOK, nil)
	attempt := strings.Repeat("6", 64)
	requestFor := func(deviceID string) map[string]any {
		return map[string]any{"op": "requestAlternateConsent", "anchorDigest": offer.Digest, "attemptId": attempt, "siblingDeviceId": deviceID}
	}
	request := requestFor(target.DeviceID)
	lookup := requestFor(target.DeviceID)
	lookup["op"] = "lookupAlternateConsentRequest"
	send(originalPeer, request, http.StatusForbidden, nil)
	send(sender, requestFor(original.Device.DeviceID), http.StatusForbidden, nil)
	send(sender, requestFor(retained.Device.DeviceID), http.StatusForbidden, nil)
	send(sender, requestFor(strings.Repeat("f", 64)), http.StatusForbidden, nil)

	// Dropping the original authenticated connection models an offline device
	// whose signed identity and authorization still exist.
	publisher.gate.runtime.discardCredential(originalPeer.credential)
	if err := originalPeer.connection.Close(); err != nil {
		t.Fatal(err)
	}
	targetHead := original.RosterHead
	if scenario == "signed-removal" {
		oldKeys, successorKeys := newTestMemberSigner(72), newTestMemberSigner(73)
		if _, err := publisher.gate.change(ctx, strings.Repeat("9", 64), func(ctx context.Context, tx *sql.Tx) error {
			previous, err := loadRelayRoster(ctx, tx, fixture.scope, original.Device.ProfileID)
			if err != nil {
				return err
			}
			proof := signTestRelayRoster(t, oldKeys.root, successorKeys.device, previous.verifiedRelayRoster, fixture.now)
			decision, err := observeRelayRoster(ctx, tx, fixture.scope, original.Device.ProfileID, fixture.now, 15*time.Minute, 4, proof,
				func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
					return nil
				})
			if err != nil || decision != relayRosterAccepted {
				t.Fatalf("publish signed removal of old device: %q, %v", decision, err)
			}
			targetHead = verifiedTestRelayRoster(t, proof).head
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		routeStatus(offer.Digest, sender, false)
	}

	disabled := open(withoutAlternate, retained.Device, "")
	send(disabled, request, http.StatusForbidden, nil)
	send(disabled, discover, http.StatusForbidden, nil)
	send(disabled, lookup, http.StatusForbidden, nil)
	publisher.gate.runtime.discardCredential(disabled.credential)
	targetPeer := open(dial, target, "1")
	send(targetPeer, discover, http.StatusForbidden, nil)
	send(sender, map[string]any{"op": "getAlternateConsentRoster", "digest": offer.Digest,
		"knownRevision": 1, "knownHead": strings.Repeat("f", 64)}, http.StatusForbidden, nil)
	beforeDiscovery := func() relayHostAuthorityHead {
		t.Helper()
		var head relayHostAuthorityHead
		if err := publisher.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
			var err error
			head, err = publisher.gate.authority.current(ctx, tx)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return head
	}
	before := beforeDiscovery()
	var roster relayDirectConsentRefreshRosterReply
	send(sender, discover, http.StatusOK, &roster)
	verified, err := verifyRelayRoster(roster.Roster)
	if err != nil || verified.head != targetHead || verified.profileID != target.ProfileID || roster.Chain == nil ||
		!slices.ContainsFunc(roster.Roster.Record.Devices, func(device relayRosterDevice) bool {
			return device.DeviceID == target.DeviceID
		}) {
		t.Fatalf("alternate discovery did not return the exact signed target roster: %+v, %v", roster, err)
	}
	if scenario == "signed-removal" {
		if len(roster.Chain) != 1 || relayRosterDeviceKey(roster.Roster.Record, original.Device.DeviceID) != "" {
			t.Fatal("signed removal discovery did not exclude the old device and prove its predecessor")
		}
		previous, err := verifyRelayRoster(roster.Chain[0])
		if err != nil || previous.head != original.RosterHead || !relayRosterFollows(previous, verified) {
			t.Fatal("alternate roster proof was detached from the exact old signed head")
		}
		send(sender, map[string]any{"op": "getDirectConsentRefreshRoster", "digest": offer.Digest,
			"knownRevision": 1, "knownHead": original.RosterHead}, http.StatusForbidden, nil)
		send(sender, map[string]any{"op": "getAlternateConsentRoster", "digest": offer.Digest,
			"knownRevision": verified.proof.Record.Revision, "knownHead": verified.head}, http.StatusOK, &roster)
	}
	if len(roster.Chain) != 0 || beforeDiscovery() != before {
		t.Fatal("exact-current discovery included history or changed protected relay authority")
	}
	send(sender, lookup, http.StatusForbidden, nil)
	if beforeDiscovery() != before {
		t.Fatal("absent lookup created or cleaned up a collection")
	}
	var pending relaySiblingCollectionReply
	send(sender, request, http.StatusOK, &pending)
	if pending.State != "pending" || pending.ExpiresAtMS <= fixture.now.UnixMilli() || pending.relayDirectConsentIssueReply != nil {
		t.Fatalf("alternate invitation did not start inert: %+v", pending)
	}
	collection := func() relaySiblingCollection {
		t.Helper()
		var row relaySiblingCollection
		if err := publisher.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
			var err error
			row, err = loadRelaySiblingCollection(ctx, tx, fixture.scope, attempt)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return row
	}
	lookupHead, lookupRow := beforeDiscovery(), collection()
	var currentPending relaySiblingCollectionReply
	send(sender, lookup, http.StatusOK, &currentPending)
	if currentPending != pending {
		t.Fatalf("lookup changed pending invitation: %+v / %+v", pending, currentPending)
	}
	send(targetPeer, lookup, http.StatusForbidden, nil)
	for _, field := range []string{"anchorDigest", "attemptId", "siblingDeviceId"} {
		bad := requestFor(target.DeviceID)
		bad["op"] = lookup["op"]
		bad[field] = strings.Repeat("f", 64)
		send(sender, bad, http.StatusForbidden, nil)
	}
	malformed := requestFor(target.DeviceID)
	malformed["op"], malformed["replaceDigest"] = lookup["op"], strings.Repeat("f", 64)
	malformedPeer := open(dial, retained.Device, "1")
	send(malformedPeer, malformed, http.StatusForbidden, nil)
	publisher.gate.runtime.discardCredential(malformedPeer.credential)
	if beforeDiscovery() != lookupHead || collection() != lookupRow {
		t.Fatal("lookup mutated the pending collection or Host authority")
	}
	if scenario == "expired-pending" {
		fence := fixture.store.relayEffectFence()
		fence.Lock()
		fixture.now = time.UnixMilli(pending.ExpiresAtMS)
		fence.Unlock()
		send(sender, lookup, http.StatusForbidden, nil)
		if beforeDiscovery() != lookupHead || collection() != lookupRow {
			t.Fatal("expired lookup renewed or deleted the pending ticket")
		}
		send(sender, request, http.StatusOK, &currentPending)
		if currentPending.State != "pending" || collection().Ticket == lookupRow.Ticket {
			t.Fatal("explicit request did not replace an expired pending ticket")
		}
		return
	}
	list := func(peer *relayAttachmentHTTPTestPeer, op string, size int) []relaySiblingInvitation {
		t.Helper()
		var result struct{ Items []relaySiblingInvitation }
		send(peer, map[string]any{"op": op}, http.StatusOK, &result)
		if result.Items == nil || len(result.Items) != size {
			t.Fatalf("%s items = %+v, want %d", op, result.Items, size)
		}
		return result.Items
	}
	list(sender, "listAlternateConsentRequests", 0)
	list(targetPeer, "listSiblingConsentRequests", 0)
	invite := list(targetPeer, "listAlternateConsentRequests", 1)[0]
	if invite.AttemptID != attempt || !validHexID(invite.Ticket, 64) || invite.PeerDeviceID != retained.Device.DeviceID ||
		invite.PeerProfileID != retained.Device.ProfileID || invite.ExpiresAtMS != pending.ExpiresAtMS {
		t.Fatalf("invalid exact alternate invitation: %+v", invite)
	}
	accept := map[string]any{"op": "acceptAlternateConsent", "attemptId": attempt, "ticket": invite.Ticket}
	send(targetPeer, map[string]any{"op": "acceptSiblingConsent", "attemptId": attempt, "ticket": invite.Ticket}, http.StatusForbidden, nil)
	send(sender, accept, http.StatusForbidden, nil)
	send(targetPeer, map[string]any{"op": "acceptAlternateConsent", "attemptId": attempt, "ticket": strings.Repeat("f", 64)},
		http.StatusForbidden, nil)
	type alternateReply struct {
		State string
		relayDirectConsentIssueReply
		LocalRosterHead string
		PeerRosterHead  string
	}
	readReady := func(acceptance map[string]any) alternateReply {
		t.Helper()
		var left, right alternateReply
		send(targetPeer, acceptance, http.StatusOK, &right)
		head, row := beforeDiscovery(), collection()
		send(sender, lookup, http.StatusOK, &left)
		var explicit alternateReply
		send(sender, request, http.StatusOK, &explicit)
		if left != explicit || beforeDiscovery() != head || collection() != row {
			t.Fatal("ready lookup differed from explicit retrieval or mutated authority")
		}
		send(targetPeer, lookup, http.StatusForbidden, nil)
		if left.State != "ready" || right.State != "ready" || left.Digest != right.Digest || !validHexID(left.Digest, 64) ||
			left.Digest == offer.Digest || left.PeerProfileID != target.ProfileID || left.PeerDeviceID != target.DeviceID ||
			right.PeerProfileID != retained.Device.ProfileID || right.PeerDeviceID != retained.Device.DeviceID ||
			left.LocalRosterHead != retained.RosterHead || left.PeerRosterHead != targetHead ||
			right.LocalRosterHead != targetHead || right.PeerRosterHead != retained.RosterHead ||
			left.ChallengeExpiresAtMS <= fixture.now.UnixMilli() || left.ChallengeExpiresAtMS != right.ChallengeExpiresAtMS ||
			left.RouteExpiresAtMS <= left.ChallengeExpiresAtMS || left.RouteExpiresAtMS > anchor.route.ExpiresAtMS ||
			left.RouteExpiresAtMS != right.RouteExpiresAtMS {
			t.Fatalf("inconsistent ready terms: %+v / %+v", left, right)
		}

		if err := publisher.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
			stored, err := loadRelayDirectConsentOfferByDigest(ctx, tx, fixture.scope, left.Digest)
			if err != nil {
				return err
			}
			record, err := loadRelayDirectConsent(ctx, tx, stored.Terms.pair())
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if record.confirmations != 0 {
				t.Fatalf("alternate invitation acceptance wrote a confirmation: %d", record.confirmations)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return left
	}
	left := readReady(accept)
	packet := map[string]any{"op": "submit", "recipientId": target.ProfileID, "recipientDeviceId": target.DeviceID,
		"envelopeId": strings.Repeat("8", 64), "expiresAtMs": fixture.now.Add(15 * time.Second).UnixMilli(),
		"ciphertext": base64.StdEncoding.EncodeToString([]byte("opaque packet addressed to alternate device"))}
	ordinaryConfirm := map[string]any{"op": "confirmDirectConsent", "digest": left.Digest}
	confirmAlternate := map[string]any{"op": "confirmAlternateConsent", "digest": left.Digest}
	routeStatus(left.Digest, sender, false)
	send(sender, ordinaryConfirm, http.StatusForbidden, nil)
	send(targetPeer, ordinaryConfirm, http.StatusForbidden, nil)
	send(sender, packet, http.StatusForbidden, nil)
	confirm(sender, confirmAlternate, false)
	confirm(sender, confirmAlternate, false)
	routeStatus(left.Digest, sender, false)
	send(sender, packet, http.StatusForbidden, nil)
	if scenario == "revoke-between-halves" {
		send(sender, map[string]any{"op": "invalidateDirectConsent", "digest": offer.Digest, "requestId": strings.Repeat("2", 64)},
			http.StatusOK, nil)
		send(targetPeer, confirmAlternate, http.StatusForbidden, nil)
		send(sender, request, http.StatusForbidden, nil)
		send(sender, discover, http.StatusForbidden, nil)
		head, row := beforeDiscovery(), collection()
		send(sender, lookup, http.StatusForbidden, nil)
		if beforeDiscovery() != head || collection() != row {
			t.Fatal("revoked lookup mutated authority")
		}
		routeStatus(left.Digest, sender, false)
		send(sender, packet, http.StatusForbidden, nil)
		return
	}

	second := targetPeer
	if scenario == "expired-one-half" {
		oldDigest := left.Digest
		fence := fixture.store.relayEffectFence()
		fence.Lock()
		fixture.now = time.UnixMilli(left.ChallengeExpiresAtMS)
		fence.Unlock()
		send(targetPeer, confirmAlternate, http.StatusForbidden, nil)
		head, row := beforeDiscovery(), collection()
		send(sender, lookup, http.StatusForbidden, nil)
		if beforeDiscovery() != head || collection() != row {
			t.Fatal("expired lookup mutated the ready collection or cleared an accepted half")
		}
		var replacement relaySiblingCollectionReply
		send(sender, request, http.StatusOK, &replacement)
		if replacement.State != "pending" || replacement.relayDirectConsentIssueReply != nil ||
			replacement.ExpiresAtMS <= fixture.now.UnixMilli() {
			t.Fatalf("expired half did not return to inert collection: %+v", replacement)
		}
		newInvite := list(targetPeer, "listAlternateConsentRequests", 1)[0]
		if newInvite.AttemptID != attempt || newInvite.Ticket == invite.Ticket {
			t.Fatalf("renewal reused the old invitation: %+v", newInvite)
		}
		send(targetPeer, accept, http.StatusForbidden, nil)
		accept["ticket"] = newInvite.Ticket
		left = readReady(accept)
		if left.Digest == oldDigest {
			t.Fatal("renewal reused the expired consent digest")
		}
		send(sender, confirmAlternate, http.StatusForbidden, nil)
		send(targetPeer, confirmAlternate, http.StatusForbidden, nil)
		confirmAlternate["digest"] = left.Digest
		confirm(targetPeer, confirmAlternate, false)
		routeStatus(left.Digest, sender, false)
		packet["expiresAtMs"] = fixture.now.Add(15 * time.Second).UnixMilli()
		send(sender, packet, http.StatusForbidden, nil)
		second = sender
	}
	confirm(second, confirmAlternate, true)
	confirm(sender, confirmAlternate, true)
	routeStatus(left.Digest, sender, true)
	send(sender, packet, http.StatusOK, nil)
	send(targetPeer, map[string]any{"op": "fetch", "senderId": retained.Device.ProfileID, "senderDeviceId": retained.Device.DeviceID,
		"envelopeId": packet["envelopeId"]}, http.StatusOK, nil)
	send(targetPeer, map[string]any{"op": "fetch", "senderId": retained.Device.ProfileID, "senderDeviceId": retained.Device.DeviceID,
		"envelopeId": oldEnvelope}, http.StatusForbidden, nil)
	send(targetPeer, map[string]any{"op": "getConsentReceipt", "digest": offer.Digest}, http.StatusForbidden, nil)
	send(sender, map[string]any{"op": "getConsentReceipt", "digest": left.Digest}, http.StatusForbidden, nil)
	send(sender, map[string]any{"op": "getRefreshedConsentReceipt", "digest": left.Digest, "anchorDigest": offer.Digest},
		http.StatusForbidden, nil)
	send(sender, map[string]any{"op": "claimConsentPreKey", "digest": left.Digest, "attemptId": oldAttempt}, http.StatusForbidden, nil)
	if scenario == "signed-removal" {
		proof := publishTestSignedConsentPreKey(t, ctx, fixture, targetPeer, target, targetHead)
		claim := map[string]any{"op": "claimConsentPreKey", "digest": left.Digest, "attemptId": strings.Repeat("a", 64)}
		send(targetPeer, claim, http.StatusForbidden, nil)
		head := beforeDiscovery()
		var claimed struct{ Proof *relaySignalPreKeyProof }
		send(sender, claim, http.StatusOK, &claimed)
		committed := beforeDiscovery()
		if claimed.Proof == nil || *claimed.Proof != proof || committed == head {
			t.Fatal("the new device did not supply its own freshly allocated ordinary prekeys")
		}
		var retry struct{ Proof *relaySignalPreKeyProof }
		send(sender, claim, http.StatusOK, &retry)
		if retry.Proof == nil || *retry.Proof != proof || beforeDiscovery() != committed {
			t.Fatal("exact retry did not return the same prekey proof without advancing authority")
		}
		send(sender, map[string]any{"op": "claimConsentPreKey", "digest": left.Digest, "attemptId": oldAttempt}, http.StatusForbidden, nil)
	}

	if err := publisher.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		allocated, err := relaypolicy.HasConsentSignalPreKeyAllocation(ctx, tx, fixture.scope, oldClaim)
		if err != nil || !allocated {
			t.Fatalf("original prekey allocation was modified or discarded: %t, %v", allocated, err)
		}
		originalBytes, _, err := relaypolicy.ReadConsentSignalReceipt(ctx, tx, fixture.scope, offer.Digest)
		if err != nil || !bytes.Equal(originalBytes, oldReceipt) {
			t.Fatalf("original receipt was modified or discarded: %x, %v", originalBytes, err)
		}
		alternateBytes, _, err := relaypolicy.ReadConsentSignalReceipt(ctx, tx, fixture.scope, left.Digest)
		if err != nil || alternateBytes != nil {
			t.Fatalf("new device inherited original receipt: %x, %v", alternateBytes, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
