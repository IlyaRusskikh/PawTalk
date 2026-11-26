package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayRosterHistoryRetainsLatestSignedLinks(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	root, writer := newTestMemberSigner(20).root, fixture.key
	proof := signTestRelayRoster(t, root, writer, verifiedRelayRoster{}, fixture.now)
	known := make([]verifiedRelayRoster, 0, relayRosterHistoryLimit+2)
	for range relayRosterHistoryLimit + 2 {
		verified := verifiedTestRelayRoster(t, proof)
		observeTestRelayRoster(t, fixture, verified.profileID, proof, relayRosterAccepted, nil)
		known = append(known, verified)
		fixture.now = fixture.now.Add(31 * time.Minute)
		// A renewed writer approval at each link exercises explicit writer
		// transfer continuity even though this fixture retains the same key.
		proof = signTestRelayRoster(t, root, writer, verified, fixture.now)
	}
	ctx := t.Context()
	tx := fixture.tx(t)
	defer tx.Rollback()
	current, err := loadRelayRoster(ctx, tx, fixture.scope, known[0].profileID)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := loadFriendRosterChain(ctx, tx, fixture.scope, current, 2, known[1].head)
	if err != nil || len(chain) != relayRosterHistoryLimit {
		t.Fatalf("retained chain length = %d, %v", len(chain), err)
	}
	for index, proof := range chain {
		if verified := verifiedTestRelayRoster(t, proof); verified.head != known[index+1].head {
			t.Fatalf("unexpected chain proof at index %d", index)
		}
	}
	if chain[len(chain)-1].Record.ExpiresMS >= current.proof.Record.ExpiresMS-(10*time.Minute).Milliseconds() {
		t.Fatal("fixture did not cross expiration of the archived rosters")
	}
	for _, tc := range []struct {
		revision int64
		head     string
	}{
		{1, known[0].head}, {2, strings.Repeat("a", 64)}, {current.proof.Record.Revision, current.head},
	} {
		if got, err := loadFriendRosterChain(ctx, tx, fixture.scope, current, tc.revision, tc.head); !errors.Is(err, errRelayRosterDenied) || got != nil {
			t.Fatalf("unexpected proof for ineligible head at revision %d: %v", tc.revision, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM relay_session_roster_history WHERE revision=3`); err != nil {
		t.Fatal(err)
	}
	if got, err := loadFriendRosterChain(ctx, tx, fixture.scope, current, 2, known[1].head); !errors.Is(err, errRelayRosterDenied) || got != nil {
		t.Fatalf("a gap exposed a partial sequence: %v", err)
	}
	if got, err := loadFriendRosterChain(ctx, tx, fixture.scope, current, 4, known[3].head); err != nil || len(got) != relayRosterHistoryLimit-2 {
		t.Fatalf("complete later tail unavailable: %d, %v", len(got), err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE relay_session_roster_history SET proof='{}' WHERE revision=4`); err != nil {
		t.Fatal(err)
	}
	if got, err := loadFriendRosterChain(ctx, tx, fixture.scope, current, 4, known[3].head); !errors.Is(err, errRelayRosterDenied) || got != nil {
		t.Fatalf("tampered proof exposed a partial sequence: %v", err)
	}
}

func TestRelayRosterHistoryEmptySchemaAndTamperAffectAuthorityAsExpected(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	root, writer := newTestMemberSigner(20).root, fixture.key
	initial := signTestRelayRoster(t, root, writer, verifiedRelayRoster{}, fixture.now)
	verified := verifiedTestRelayRoster(t, initial)
	observeTestRelayRoster(t, fixture, verified.profileID, initial, relayRosterAccepted, nil)
	ctx := t.Context()
	tx := fixture.tx(t)
	defer tx.Rollback()
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 32}
	withEmptySchema, err := authority.authorityDigest(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE relay_session_roster_history`); err != nil {
		t.Fatal(err)
	}
	if legacy, err := authority.authorityDigest(ctx, tx); err != nil || legacy != withEmptySchema {
		t.Fatalf("empty additive table changed the legacy digest: %v", err)
	}
	if err := archiveRelayRoster(ctx, tx, fixture.scope, verified); err != nil {
		t.Fatalf("legacy schema cannot replace existing roster: %v", err)
	}
	if err := relaypolicy.EnsureSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := archiveRelayRoster(ctx, tx, fixture.scope, verified); err != nil {
		t.Fatal(err)
	}
	stored, err := authority.authorityDigest(ctx, tx)
	if err != nil || stored == withEmptySchema {
		t.Fatalf("persisted proof missing from authority digest: %v", err)
	}
	tampered := initial
	tampered.Record.ExpiresMS--
	encoded, err := json.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE relay_session_roster_history SET proof=?`, string(encoded)); err != nil {
		t.Fatal(err)
	}
	if changed, err := authority.authorityDigest(ctx, tx); err != nil || changed == stored {
		t.Fatalf("tampered proof did not change the authority digest: %v", err)
	}
}
