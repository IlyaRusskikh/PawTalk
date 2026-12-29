package main

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayDirectRouteTestFixture struct {
	*relaySessionTestFixture
	senderSigner, recipientSigner testMemberSigner
	permission relayDirectRoutePermission
	address    relaypolicy.DeviceEnvelopeAddress
	sibling    string
}

func newRelayDirectRouteTestFixture(t *testing.T, scopes ...relaypolicy.FriendCodeScope) *relayDirectRouteTestFixture {
	t.Helper()
	fixture := newRelayRosterTestFixture(t, scopes...)
	sender, recipient, sibling := newTestMemberSigner(71), newTestMemberSigner(72), newTestMemberSigner(73)
	senderProof := signTestRelayRoster(t, sender.root, sender.device, verifiedRelayRoster{}, fixture.now)
	recipientProof := signTestRelayRoster(t, recipient.root, recipient.device, verifiedRelayRoster{}, fixture.now, sibling.device)
	senderRoster := verifiedTestRelayRoster(t, senderProof)
	recipientRoster := verifiedTestRelayRoster(t, recipientProof)
	issueRelayRosterTestGrant(t, fixture, "route-sender", senderRoster.profileID)
	issueRelayRosterTestGrant(t, fixture, "route-recipient", recipientRoster.profileID)
	observeTestRelayRoster(t, fixture, senderRoster.profileID, senderProof, relayRosterAccepted, nil)
	observeTestRelayRoster(t, fixture, recipientRoster.profileID, recipientProof, relayRosterAccepted, nil)
	permission := relayDirectRoutePermission{
		SenderID: senderRoster.profileID, SenderDeviceID: senderProof.Approval.WriterDevice, SenderGrantID: "route-sender",
		RecipientID: recipientRoster.profileID, RecipientDeviceID: recipientProof.Approval.WriterDevice, RecipientGrantID: "route-recipient",
		Revision: 1, ExpiresAtMS: fixture.now.Add(2 * time.Minute).UnixMilli(),
	}
	return &relayDirectRouteTestFixture{
		relaySessionTestFixture: fixture, permission: permission, senderSigner: sender, recipientSigner: recipient,
		sibling: publicKeyID(sibling.device.Public().(ed25519.PublicKey)),
		address: relaypolicy.DeviceEnvelopeAddress{
			DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{
				SenderID: permission.SenderID, SenderDeviceID: permission.SenderDeviceID, EnvelopeID: strings.Repeat("b", 64),
			},
			RecipientID: permission.RecipientID, RecipientDeviceID: permission.RecipientDeviceID,
		},
	}
}

func (fixture *relayDirectRouteTestFixture) storePermission(t *testing.T, scope relaypolicy.FriendCodeScope,
	at time.Time, expected int64, permission relayDirectRoutePermission, reject bool,
) {
	t.Helper()
	tx := fixture.tx(t)
	defer tx.Rollback()
	err := storeRelayDirectRoute(t.Context(), tx, scope, at, expected, permission)
	if (err != nil) != reject {
		t.Fatalf("store route revision %d from %d: %v, expected rejection = %t", permission.Revision, expected, err, reject)
	}
	if !reject {
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
}

func (fixture *relayDirectRouteTestFixture) checkPermission(t *testing.T, scope relaypolicy.FriendCodeScope,
	address relaypolicy.DeviceEnvelopeAddress, at time.Time, permission *relayDirectRoutePermission,
) {
	t.Helper()
	tx := fixture.tx(t)
	defer tx.Rollback()
	window, err := authorizeStoredRelayDirectRoute(t.Context(), tx, scope, address, at)
	if permission == nil {
		if !errors.Is(err, errRelayDirectRouteDenied) || window != (relayDirectRouteWindow{}) {
			t.Fatalf("unauthorized route returned (%+v, %v)", window, err)
		}
		return
	}
	if err != nil || window.SenderGrantID != permission.SenderGrantID || window.RecipientGrantID != permission.RecipientGrantID ||
		window.Revision != permission.Revision ||
		!window.ExpiresAt.Equal(time.UnixMilli(permission.ExpiresAtMS)) {
		t.Fatalf("authorized route returned (%+v, %v), want grant %s through %d", window, err,
			permission.RecipientGrantID, permission.ExpiresAtMS)
	}
}

func TestStoredRelayDirectRouteExactScopeAndExpiry(t *testing.T) {
	fixture := newRelayDirectRouteTestFixture(t)
	fixture.checkPermission(t, fixture.scope, fixture.address, fixture.now, nil)
	fixture.storePermission(t, fixture.scope, fixture.now, 0, fixture.permission, false)
	fixture.checkPermission(t, fixture.scope, fixture.address, fixture.now, &fixture.permission)

	anotherEnvelope := fixture.address
	anotherEnvelope.EnvelopeID = strings.Repeat("c", 64)
	fixture.checkPermission(t, fixture.scope, anotherEnvelope, fixture.now, &fixture.permission)
	sibling := fixture.address
	sibling.RecipientDeviceID = fixture.sibling
	fixture.checkPermission(t, fixture.scope, sibling, fixture.now, nil)

	reverse := relaypolicy.DeviceEnvelopeAddress{
		DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{
			SenderID: fixture.address.RecipientID, SenderDeviceID: fixture.address.RecipientDeviceID, EnvelopeID: fixture.address.EnvelopeID,
		},
		RecipientID: fixture.address.SenderID, RecipientDeviceID: fixture.address.SenderDeviceID,
	}
	fixture.checkPermission(t, fixture.scope, reverse, fixture.now, nil)

	foreign := fixture.scope
	foreign.GenerationID = strings.Repeat("7", 64)
	fixture.checkPermission(t, foreign, fixture.address, fixture.now, nil)
	fixture.storePermission(t, foreign, fixture.now, 0, fixture.permission, true)
	expiry := time.UnixMilli(fixture.permission.ExpiresAtMS)
	fixture.checkPermission(t, fixture.scope, fixture.address, expiry.Add(-time.Millisecond), &fixture.permission)
	fixture.checkPermission(t, fixture.scope, fixture.address, expiry, nil)
}

func TestStoredRelayDirectRouteCASRevocationAndCheckpointDigest(t *testing.T) {
	fixture := newRelayDirectRouteTestFixture(t)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 32}
	empty := testRelayAuthorityDigest(t, fixture.relaySessionTestFixture, authority, nil)
	initial := fixture.permission

	gap := initial
	gap.Revision = 2
	fixture.storePermission(t, fixture.scope, fixture.now, 1, gap, true)
	badGrant := initial
	badGrant.RecipientGrantID = initial.SenderGrantID
	fixture.storePermission(t, fixture.scope, fixture.now, 0, badGrant, true)
	unknownDevice := initial
	unknownDevice.RecipientDeviceID = strings.Repeat("c", 64)
	fixture.storePermission(t, fixture.scope, fixture.now, 0, unknownDevice, true)
	fixture.storePermission(t, fixture.scope, fixture.now, 0, initial, false)
	active := testRelayAuthorityDigest(t, fixture.relaySessionTestFixture, authority, nil)
	if active == empty {
		t.Fatal("authority digest omitted the route permission")
	}

	revoked := initial
	revoked.Revision++
	revoked.Revoked = true
	mutated := revoked
	mutated.ExpiresAtMS++
	fixture.storePermission(t, fixture.scope, fixture.now, initial.Revision, mutated, true)
	fixture.checkPermission(t, fixture.scope, fixture.address, fixture.now, &initial)
	fixture.storePermission(t, fixture.scope, fixture.now, initial.Revision, revoked, false)
	fixture.checkPermission(t, fixture.scope, fixture.address, fixture.now, nil)
	fixture.storePermission(t, fixture.scope, fixture.now, initial.Revision, revoked, true)
	if digest := testRelayAuthorityDigest(t, fixture.relaySessionTestFixture, authority, nil); digest == active || digest == empty {
		t.Fatal("authority digest omitted the revoked route revision")
	}

	restored := initial
	restored.Revision = revoked.Revision + 1
	fixture.storePermission(t, fixture.scope, fixture.now, revoked.Revision, restored, false)
	fixture.checkPermission(t, fixture.scope, fixture.address, fixture.now, &restored)
}

func TestStoredRelayDirectRouteRequiresExactLiveGrantLineage(t *testing.T) {
	fixture := newRelayDirectRouteTestFixture(t)
	initial := fixture.permission
	fixture.storePermission(t, fixture.scope, fixture.now, 0, initial, false)
	tx := fixture.tx(t)
	defer tx.Rollback()
	if err := relaypolicy.Revoke(t.Context(), tx, fixture.now, relaypolicy.Revocation{GrantID: initial.RecipientGrantID}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	issueRelayRosterTestGrant(t, fixture.relaySessionTestFixture, "route-replacement", initial.RecipientID)
	fixture.checkPermission(t, fixture.scope, fixture.address, fixture.now, nil)

	next := initial
	next.Revision++
	fixture.storePermission(t, fixture.scope, fixture.now, initial.Revision, next, true)
	next.RecipientGrantID = "route-replacement"
	fixture.storePermission(t, fixture.scope, fixture.now, initial.Revision, next, false)
	fixture.checkPermission(t, fixture.scope, fixture.address, fixture.now, &next)
}

func TestStoredRelayDirectRouteRosterRemovalRevokesWithoutResurrection(t *testing.T) {
	fixture := newRelayDirectRouteTestFixture(t)
	primary := fixture.permission
	sibling := primary
	sibling.RecipientDeviceID = fixture.sibling
	siblingAddress := fixture.address
	siblingAddress.RecipientDeviceID = fixture.sibling
	fixture.storePermission(t, fixture.scope, fixture.now, 0, primary, false)
	fixture.storePermission(t, fixture.scope, fixture.now, 0, sibling, false)
	fixture.checkPermission(t, fixture.scope, siblingAddress, fixture.now, &sibling)

	recipient, siblingSigner := newTestMemberSigner(72), newTestMemberSigner(73)
	initial := signTestRelayRoster(t, recipient.root, recipient.device, verifiedRelayRoster{}, fixture.now, siblingSigner.device)
	current := verifiedTestRelayRoster(t, initial)
	removed := initial
	removed.Record.Revision, removed.Record.Predecessor = 2, current.head
	removed.Record.Devices = slices.DeleteFunc(slices.Clone(initial.Record.Devices), func(device relayRosterDevice) bool {
		return device.DeviceID == fixture.sibling
	})
	removed = signTestRelayRosterRecord(t, removed, recipient.device)
	observeTestRelayRoster(t, fixture.relaySessionTestFixture, primary.RecipientID, removed, relayRosterAccepted, nil)

	fixture.checkPermission(t, fixture.scope, fixture.address, fixture.now, &primary)
	fixture.checkPermission(t, fixture.scope, siblingAddress, fixture.now, nil)
	tx := fixture.tx(t)
	tombstone, err := loadRelayDirectRoute(t.Context(), tx, fixture.scope, siblingAddress)
	_ = tx.Rollback()
	want := sibling
	want.Revision++
	want.Revoked = true
	if err != nil || tombstone != want {
		t.Fatalf("removed device permission = (%+v, %v), want retained revocation %+v", tombstone, err, want)
	}

	readded := initial
	readded.Record.Revision, readded.Record.Predecessor = 3, verifiedTestRelayRoster(t, removed).head
	readded = signTestRelayRosterRecord(t, readded, recipient.device)
	observeTestRelayRoster(t, fixture.relaySessionTestFixture, primary.RecipientID, readded, relayRosterAccepted, nil)
	fixture.checkPermission(t, fixture.scope, fixture.address, fixture.now, &primary)
	fixture.checkPermission(t, fixture.scope, siblingAddress, fixture.now, nil)

	sibling.Revision = tombstone.Revision + 1
	fixture.storePermission(t, fixture.scope, fixture.now, tombstone.Revision, sibling, false)
	fixture.checkPermission(t, fixture.scope, siblingAddress, fixture.now, &sibling)
}

func TestStoredRelayDirectRouteRejectsViewAtLedgerName(t *testing.T) {
	fixture := newRelayDirectRouteTestFixture(t)
	fixture.storePermission(t, fixture.scope, fixture.now, 0, fixture.permission, false)
	fixture.checkPermission(t, fixture.scope, fixture.address, fixture.now, &fixture.permission)
	if _, err := fixture.store.db.ExecContext(t.Context(), `
		ALTER TABLE main.relay_direct_route_permissions RENAME TO relay_direct_route_fixture;
		CREATE VIEW main.relay_direct_route_permissions AS SELECT * FROM main.relay_direct_route_fixture;
	`); err != nil {
		t.Fatal(err)
	}
	fixture.checkPermission(t, fixture.scope, fixture.address, fixture.now, nil)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 32}
	testRelayAuthorityDigest(t, fixture.relaySessionTestFixture, authority, errRelayServerAuthorityMismatch)
}
