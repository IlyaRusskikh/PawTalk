package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func testDirectRoutePairConsent(t *testing.T, fixture *relayDirectRouteTestFixture) relayVerifiedDirectRoutePairConsent {
	t.Helper()
	tx := fixture.tx(t)
	defer tx.Rollback()
	p := fixture.permission
	first, err := loadRelayRoster(t.Context(), tx, fixture.scope, p.SenderID)
	if err != nil {
		t.Fatal(err)
	}
	second, err := loadRelayRoster(t.Context(), tx, fixture.scope, p.RecipientID)
	if err != nil {
		t.Fatal(err)
	}
	return relayVerifiedDirectRoutePairConsent{Scope: fixture.scope,
		First: relayDirectRoutePairParticipant{Device: relayDirectRoutePairDevice{p.SenderID, p.SenderDeviceID},
			GrantID: p.SenderGrantID, RosterHead: first.head},
		Second: relayDirectRoutePairParticipant{Device: relayDirectRoutePairDevice{p.RecipientID, p.RecipientDeviceID},
			GrantID: p.RecipientGrantID, RosterHead: second.head},
		ExpiresAtMS: p.ExpiresAtMS, PolicyExpiresAtMS: p.ExpiresAtMS,
	}
}

func applyTestDirectRoutePair(t *testing.T, fixture *relayDirectRouteTestFixture, consent relayVerifiedDirectRoutePairConsent,
	wantChanged bool, wantErr error) {
	t.Helper()
	tx := fixture.tx(t)
	defer tx.Rollback()
	changed, err := storeRelayDirectRoutePair(t.Context(), tx, fixture.scope, fixture.now, consent)
	if changed != wantChanged || !errors.Is(err, wantErr) {
		t.Fatalf("pair consent = (%t, %v), want (%t, %v)", changed, err, wantChanged, wantErr)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestRelayDirectRoutePairManagerCommitAndExactRetry(t *testing.T) {
	fixture := newRelayDirectRouteTestFixture(t)
	consent := testDirectRoutePairConsent(t, fixture)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 32}
	// The fixture's verified rosters and grants represent previously finalized
	// authority. Seal that preexisting digest before testing the next mutation.
	old := relayHostAuthorityHead{Revision: 2, Operation: strings.Repeat("a", 64),
		Digest: testRelayAuthorityDigest(t, fixture.relaySessionTestFixture, authority, nil)}
	if _, err := fixture.store.db.Exec(`INSERT INTO relay_server_authority (id,relay_id,generation_id,revision,operation,digest)
		VALUES (1,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID, old.Revision, old.Operation, old.Digest); err != nil {
		t.Fatal(err)
	}
	_, _, secret, _ := relayHostObservationFixture()
	confirmed := old
	var prepared relayHostAuthorityHead
	var changes []string
	gate := relayAuthorityGate{authority: authority, runtime: fixture.runtime(t, nil), project: "pawtalk-012345abcdef",
		secret: secret, clock: func() time.Time { return fixture.now },
		observe: func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			if request.Head != confirmed {
				t.Fatalf("observed unauthorized checkpoint %#v; want %#v", request.Head, confirmed)
			}
			return validRelayHostTestResponse(t, secret, request), nil
		},
		transition: func(_ context.Context, request relayHostTransitionRequest) (relayHostObservationResponse, error) {
			if request.Predecessor != confirmed {
				t.Fatal("transition did not bind the current checkpoint")
			}
			switch request.Action {
			case relayHostPrepare:
				prepared = request.Successor
			case relayHostFinalize:
				if request.Successor != prepared {
					t.Fatal("unprepared successor")
				}
				confirmed = prepared
			default:
				t.Fatal("unexpected authority transition")
			}
			changes = append(changes, request.Action)
			mac, err := request.mac(secret, relayHostTransitionResponseDomain)
			return relayHostObservationResponse{MAC: hex.EncodeToString(mac)}, err
		},
	}
	unchanged := errors.New("fixture consent replay needs no transition")
	applyConsent := func(ctx context.Context, tx *sql.Tx) error {
		changed, err := storeRelayDirectRoutePair(ctx, tx, fixture.scope, fixture.now, consent)
		if err == nil && !changed {
			return unchanged
		}
		return err
	}
	newHead, err := gate.change(t.Context(), strings.Repeat("b", 64), applyConsent)
	if err != nil || newHead != confirmed || newHead.Digest == old.Digest || newHead.Revision != old.Revision+1 ||
		!slices.Equal(changes, []string{relayHostPrepare, relayHostFinalize}) {
		t.Fatalf("pair checkpoint = (%+v, %v), transitions %v", newHead, err, changes)
	}
	addresses := directRoutePairAddresses(consent.First.Device, consent.Second.Device)
	forward := fixture.permission
	reverse := relayDirectRoutePermission{SenderID: forward.RecipientID, SenderDeviceID: forward.RecipientDeviceID,
		RecipientID: forward.SenderID, RecipientDeviceID: forward.SenderDeviceID, SenderGrantID: forward.RecipientGrantID,
		RecipientGrantID: forward.SenderGrantID, Revision: 1, ExpiresAtMS: forward.ExpiresAtMS}
	fixture.checkPermission(t, fixture.scope, addresses[0], fixture.now, &forward)
	fixture.checkPermission(t, fixture.scope, addresses[1], fixture.now, &reverse)
	if _, err := gate.change(t.Context(), strings.Repeat("c", 64), applyConsent); !errors.Is(err, unchanged) || len(changes) != 2 {
		t.Fatalf("exact duplicate caused another authority transition: %v, %v", err, changes)
	}
	expectRelayAuthorityCurrent(t, fixture.relaySessionTestFixture, authority, confirmed, nil)
}

func TestRelayDirectRoutePairRejectsStaleMirrorAndRollsBackWriteFailure(t *testing.T) {
	fixture := newRelayDirectRouteTestFixture(t)
	consent := testDirectRoutePairConsent(t, fixture)
	addresses := directRoutePairAddresses(consent.First.Device, consent.Second.Device)
	first := fixture.permission
	fixture.storePermission(t, fixture.scope, fixture.now, 0, first, false)
	applyTestDirectRoutePair(t, fixture, consent, false, errRelayDirectRouteDenied)
	fixture.checkPermission(t, fixture.scope, addresses[1], fixture.now, nil)
	consent.ExpectedRevisions[0] = 1
	// The primary update succeeds before the simulated second write error.
	// Even if the caller commits the rest of its transaction, that write
	// must be rolled back to the savepoint.
	if _, err := fixture.store.db.ExecContext(t.Context(), fmt.Sprintf(`
		CREATE TRIGGER fail_pair_reverse BEFORE INSERT ON relay_direct_route_permissions
		WHEN NEW.sender_id = '%s' BEGIN SELECT RAISE(ABORT, 'blocked mirror write'); END`, consent.Second.Device.ProfileID)); err != nil {
		t.Fatal(err)
	}
	tx := fixture.tx(t)
	defer tx.Rollback()
	changed, err := storeRelayDirectRoutePair(t.Context(), tx, fixture.scope, fixture.now, consent)
	if changed || err == nil || !strings.Contains(err.Error(), "blocked mirror write") {
		t.Fatalf("mirror fault: %t, %v", changed, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	fixture.checkPermission(t, fixture.scope, addresses[0], fixture.now, &first)
	fixture.checkPermission(t, fixture.scope, addresses[1], fixture.now, nil)
}

func TestRelayDirectRoutePairRequiresBoundRostersGrantsAndPolicy(t *testing.T) {
	fixture := newRelayDirectRouteTestFixture(t)
	consent := testDirectRoutePairConsent(t, fixture)
	for _, test := range []struct {
		name   string
		change func(*relayVerifiedDirectRoutePairConsent)
	}{
		{"other generation", func(c *relayVerifiedDirectRoutePairConsent) { c.Scope.GenerationID = strings.Repeat("9", 64) }},
		{"wrong roster head", func(c *relayVerifiedDirectRoutePairConsent) { c.Second.RosterHead = strings.Repeat("9", 64) }},
		{"wrong grant lineage", func(c *relayVerifiedDirectRoutePairConsent) { c.Second.GrantID = c.First.GrantID }},
		{"unknown device", func(c *relayVerifiedDirectRoutePairConsent) { c.Second.Device.DeviceID = strings.Repeat("9", 64) }},
		{"policy deadline", func(c *relayVerifiedDirectRoutePairConsent) { c.PolicyExpiresAtMS-- }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := consent
			test.change(&changed)
			applyTestDirectRoutePair(t, fixture, changed, false, errRelayDirectRouteDenied)
		})
	}
	consent.Second.Device.DeviceID = fixture.sibling
	recipient, sibling := newTestMemberSigner(72), newTestMemberSigner(73)
	initial := signTestRelayRoster(t, recipient.root, recipient.device, verifiedRelayRoster{}, fixture.now, sibling.device)
	withoutSibling := initial
	withoutSibling.Record.Revision, withoutSibling.Record.Predecessor = 2, consent.Second.RosterHead
	withoutSibling.Record.Devices = slices.DeleteFunc(slices.Clone(initial.Record.Devices), func(device relayRosterDevice) bool {
		return device.DeviceID == fixture.sibling
	})
	withoutSibling = signTestRelayRosterRecord(t, withoutSibling, recipient.device)
	observeTestRelayRoster(t, fixture.relaySessionTestFixture, consent.Second.Device.ProfileID, withoutSibling, relayRosterAccepted, nil)
	readded := initial
	readded.Record.Revision, readded.Record.Predecessor = 3, verifiedTestRelayRoster(t, withoutSibling).head
	readded = signTestRelayRosterRecord(t, readded, recipient.device)
	observeTestRelayRoster(t, fixture.relaySessionTestFixture, consent.Second.Device.ProfileID, readded, relayRosterAccepted, nil)
	// Even though no route rows existed when the device was removed, consent
	// scoped to the old enrollment cannot install a new bilateral pair.
	applyTestDirectRoutePair(t, fixture, consent, false, errRelayDirectRouteDenied)
	consent.Second.RosterHead = verifiedTestRelayRoster(t, readded).head
	applyTestDirectRoutePair(t, fixture, consent, true, nil)
}

func TestRelayDirectRoutePairUnilateralRevocationAndReauthorization(t *testing.T) {
	fixture := newRelayDirectRouteTestFixture(t)
	consent := testDirectRoutePairConsent(t, fixture)
	applyTestDirectRoutePair(t, fixture, consent, true, nil)
	addresses := directRoutePairAddresses(consent.First.Device, consent.Second.Device)
	revocation := relayVerifiedDirectRoutePairRevocation{Scope: fixture.scope, First: consent.First.Device,
		Second: consent.Second.Device, Actor: consent.Second.Device, ExpectedRevisions: [2]int64{1, 1}}
	applyRevocation := func(revocation relayVerifiedDirectRoutePairRevocation, wantChanged bool, wantErr error) {
		t.Helper()
		tx := fixture.tx(t)
		defer tx.Rollback()
		changed, err := revokeRelayDirectRoutePair(t.Context(), tx, fixture.scope, fixture.now, revocation)
		if changed != wantChanged || !errors.Is(err, wantErr) {
			t.Fatalf("revocation = (%t, %v), want (%t, %v)", changed, err, wantChanged, wantErr)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	wrongDevice := revocation
	wrongDevice.Actor.DeviceID = fixture.sibling
	applyRevocation(wrongDevice, false, errRelayDirectRouteDenied)

	// Allow unilateral closure of the remaining direction after an unrelated
	// authorized writer already revoked its mirror.
	firstClosed := fixture.permission
	firstClosed.Revision, firstClosed.Revoked = 2, true
	fixture.storePermission(t, fixture.scope, fixture.now, 1, firstClosed, false)
	applyRevocation(revocation, false, errRelayDirectRouteDenied)
	revocation.ExpectedRevisions[0] = 2
	applyRevocation(revocation, true, nil)
	applyRevocation(revocation, false, nil)
	for _, address := range addresses {
		fixture.checkPermission(t, fixture.scope, address, fixture.now, nil)
	}
	applyTestDirectRoutePair(t, fixture, consent, false, errRelayDirectRouteDenied)
	consent.ExpectedRevisions = [2]int64{2, 2}
	applyTestDirectRoutePair(t, fixture, consent, true, nil)
	applyRevocation(revocation, false, errRelayDirectRouteDenied)
	for _, address := range addresses {
		tx := fixture.tx(t)
		window, err := authorizeStoredRelayDirectRoute(t.Context(), tx, fixture.scope, address, fixture.now)
		_ = tx.Rollback()
		if err != nil || window.Revision != 3 {
			t.Fatalf("stale operation changed reauthorized route: %+v, %v", window, err)
		}
	}
}
