package main

import (
	"errors"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

// Old v3 Host authority must close when a pre-accept ledger appears. The v4
// projection covers capability admission and revocation. Event and transport
// settlement state requires its own payload checkpoint; it cannot induce one
// Host transition per message.
func TestRelayOpaqueLedgerRequiresVersionedHostAuthority(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 128}
	testRelayAuthorityDigest(t, fixture, authority, nil)
	tx := fixture.tx(t)
	if err := relaypolicy.InstallOpaqueFriendPrototypeSchema(t.Context(), tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	testRelayAuthorityDigest(t, fixture, authority, errRelayServerAuthorityMismatch)
	check := fixture.tx(t)
	if _, err := authority.authorityDigestForProtocol(t.Context(), check, 4); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("v4 accepted a v1 schema: %v", err)
	}
	check.Rollback()
	if _, err := fixture.store.db.ExecContext(t.Context(),
		`UPDATE relay_policy_schema SET version=2 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	v4 := func() string {
		t.Helper()
		check := fixture.tx(t)
		defer check.Rollback()
		digest, err := authority.authorityDigestForProtocol(t.Context(), check, 4)
		if err != nil || len(digest) != 64 {
			t.Fatalf("v4 projection: %q, %v", digest, err)
		}
		return digest
	}
	before := v4()
	tx = fixture.tx(t)
	if _, err := tx.ExecContext(t.Context(), `INSERT INTO relay_friend_opaque_capabilities
		(relay_id,generation_id,secret_digest,request_id,sender_id,sender_device_id,sender_grant_id,
		 recipient_id,recipient_device_id,recipient_grant_id,issued_at_ms,expires_at_ms)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID,
		make([]byte, 32), "request", "sender", "sender-device", "sender-grant", "recipient", "recipient-device",
		"recipient-grant", int64(1000), int64(2000)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	capabilityHead := v4()
	if before == capabilityHead {
		t.Fatal("v4 did not cover capability admission")
	}
	tx = fixture.tx(t)
	if _, err := tx.ExecContext(t.Context(), `INSERT INTO relay_friend_opaque_events
		(relay_id,generation_id,event_id,secret_digest,sender_id,sender_device_id,
		 recipient_id,recipient_device_id,ciphertext_digest,ciphertext_bytes,expires_at_ms)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID,
		"event", make([]byte, 32), "sender", "sender-device", "recipient", "recipient-device",
		make([]byte, 32), 16, int64(1800)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	after := v4()
	if capabilityHead != after {
		t.Fatal("message reservation changed the Host authority digest")
	}
	if _, err := fixture.store.db.ExecContext(t.Context(), `UPDATE relay_friend_opaque_capabilities
		SET revoked_at_ms=1900 WHERE relay_id=? AND generation_id=?`,
		fixture.scope.RelayID, fixture.scope.GenerationID); err != nil {
		t.Fatal(err)
	}
	revoked := v4()
	if revoked == after {
		t.Fatal("v4 did not cover revocation")
	}
	if _, err := fixture.store.db.ExecContext(t.Context(), `UPDATE relay_friend_opaque_events
		SET acknowledged=1,broker_sequence=5 WHERE relay_id=? AND generation_id=?`,
		fixture.scope.RelayID, fixture.scope.GenerationID); err != nil {
		t.Fatal(err)
	}
	if v4() != revoked {
		t.Fatal("transport settlement changed the Host authority digest")
	}
	testRelayAuthorityDigest(t, fixture, authority, errRelayServerAuthorityMismatch)
}

func TestRelayOpaqueAuthorityRejectsPartialOrUntrustedMainSchema(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 128}
	tx := fixture.tx(t)
	defer tx.Rollback()
	if _, err := tx.ExecContext(t.Context(), `CREATE TEMP TABLE relay_friend_opaque_capabilities (id INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if present, err := relayOpaqueAuthorityTables(t.Context(), tx); err != nil || present {
		t.Fatalf("temp table became Host authority: present=%v err=%v", present, err)
	}
	if _, err := tx.ExecContext(t.Context(), `CREATE TABLE main.relay_friend_opaque_capabilities (id INTEGER) STRICT`); err != nil {
		t.Fatal(err)
	}
	if _, err := authority.authorityDigest(t.Context(), tx); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("partial pre-accept schema accepted by v3: %v", err)
	}
	if _, err := authority.authorityDigestForProtocol(t.Context(), tx, 4); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("partial pre-accept schema accepted by v4: %v", err)
	}
	if _, err := tx.ExecContext(t.Context(), `DROP TABLE main.relay_friend_opaque_capabilities`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(t.Context(), `CREATE TABLE main.relay_friend_opaque_capabilities (id INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if _, err := authority.authorityDigest(t.Context(), tx); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("non-strict pre-accept schema accepted: %v", err)
	}
}

func TestRelayOpaqueAuthorityIgnoresTemporarySchemaShadow(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 128}
	tx := fixture.tx(t)
	defer tx.Rollback()
	if err := relaypolicy.InstallOpaqueFriendPrototypeSchema(t.Context(), tx); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(t.Context(), `UPDATE main.relay_policy_schema SET version=2 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	before, err := authority.authorityDigestForProtocol(t.Context(), tx, 4)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(t.Context(), `CREATE TEMP TABLE relay_policy_schema (id INTEGER,version INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(t.Context(), `INSERT INTO temp.relay_policy_schema VALUES (1,1)`); err != nil {
		t.Fatal(err)
	}
	if digest, err := authority.authorityDigestForProtocol(t.Context(), tx, 4); err != nil || digest != before {
		t.Fatalf("v4 followed a TEMP schema shadow: digest=%q err=%v", digest, err)
	}
}
