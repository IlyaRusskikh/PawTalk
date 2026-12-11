package main

import (
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

// This negative regression keeps the experimental v2 listener disabled until
// the Host projection has a versioned migration covering both v2 tables.
func TestRelayOpaquePrototypeIsNotCoveredByCurrentHostAuthority(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 128}
	before := testRelayAuthorityDigest(t, fixture, authority, nil)
	tx := fixture.tx(t)
	if err := relaypolicy.InstallOpaqueFriendPrototypeSchema(t.Context(), tx); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(t.Context(), `INSERT INTO relay_friend_opaque_capabilities
		(relay_id,generation_id,secret_digest,sender_id,sender_device_id,sender_grant_id,
		 recipient_id,recipient_device_id,recipient_grant_id,issued_at_ms,expires_at_ms)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID,
		make([]byte, 32), "sender", "sender-device", "sender-grant", "recipient", "recipient-device",
		"recipient-grant", int64(1000), int64(2000)); err != nil {
		t.Fatal(err)
	}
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
	after := testRelayAuthorityDigest(t, fixture, authority, nil)
	if before != after {
		t.Fatalf("current Host projection unexpectedly covers experimental v2; audit migration before enabling")
	}
	var count int
	check := fixture.tx(t)
	defer check.Rollback()
	if err := check.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM relay_friend_opaque_events`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("negative fixture did not persist v2 row: count=%d err=%v", count, err)
	}
}
