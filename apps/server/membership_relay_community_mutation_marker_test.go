//go:build linux || windows

package main

import "testing"

func TestCommunityDisclosureMarkerSeparatesAuthorityFromOrdinaryWrites(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx := t.Context()
	tx, err := fixture.runtime.store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := ensureCommunityDisclosureHeadSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := ensureCommunityDisclosureHeadSchema(ctx, tx); err == nil {
		t.Fatal("existing disclosure schema was silently reinitialized")
	}
	serial := func() int64 {
		t.Helper()
		var value int64
		if err := tx.QueryRowContext(ctx, `SELECT serial FROM community_disclosure_mutation_marker WHERE id=1`).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	if serial() != 0 {
		t.Fatal("new marker is not zero")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE protected_policy SET snapshot=CAST(json_set(snapshot,'$.ArchiveHeads."fixture"',7) AS BLOB) WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE profiles SET nickname='Presentation',revision=revision+1 WHERE profile_id=?`, fixture.member.ProfileID); err != nil {
		t.Fatal(err)
	}
	if serial() != 0 {
		t.Fatal("ordinary archive or profile presentation advanced authority marker")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE protected_policy SET snapshot=CAST(json_set(snapshot,'$.PolicyAnchored',0) AS BLOB) WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if serial() != 1 {
		t.Fatal("protected authority edit did not advance marker")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_admission_profile_bans
		(profile_id,banned,revision,changed_at_ms) VALUES(?,1,1,?)`, fixture.member.ProfileID, fixture.clock.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if serial() != 2 {
		t.Fatal("Relay authority insert did not advance marker")
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM relay_admission_profile_bans WHERE profile_id=?`, fixture.member.ProfileID); err != nil {
		t.Fatal(err)
	}
	if serial() != 3 {
		t.Fatal("Relay authority delete did not advance marker")
	}
	for _, key := range communityDisclosurePolicyKeys {
		if _, err := tx.ExecContext(ctx, `SAVEPOINT authority_key_probe`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE protected_policy
			SET snapshot=CAST(json_set(snapshot,?,json_array('marker-probe')) AS BLOB) WHERE id=1`, "$."+key); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		if serial() != 4 {
			t.Fatalf("policy field %s did not advance marker", key)
		}
		if _, err := tx.ExecContext(ctx, `ROLLBACK TO authority_key_probe`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `RELEASE authority_key_probe`); err != nil {
			t.Fatal(err)
		}
	}
	var triggerCount int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name LIKE 'community_disclosure_%'`).Scan(&triggerCount); err != nil {
		t.Fatal(err)
	}
	if triggerCount != (len(communityDisclosureAuthorityTables)+1)*3 {
		t.Fatalf("trigger coverage=%d", triggerCount)
	}
	if _, err := tx.ExecContext(ctx, `DROP TRIGGER community_disclosure_relay_admission_grants_update`); err != nil {
		t.Fatal(err)
	}
	if communityDisclosureTriggersPresent(ctx, tx) {
		t.Fatal("missing authority trigger accepted after schema change")
	}
	if err := ensureCommunityDisclosureHeadSchema(ctx, tx); err == nil || communityDisclosureTriggersPresent(ctx, tx) {
		t.Fatal("missing trigger was silently repaired behind the Host anchor")
	}
	if _, err := tx.ExecContext(ctx, `CREATE TRIGGER community_disclosure_relay_admission_grants_update
		AFTER UPDATE ON main.relay_admission_grants BEGIN SELECT 1; END`); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name GLOB 'community_disclosure_*'`).Scan(&triggerCount); err != nil {
		t.Fatal(err)
	}
	if triggerCount != (len(communityDisclosureAuthorityTables)+1)*3 || communityDisclosureTriggersPresent(ctx, tx) {
		t.Fatal("altered authority trigger accepted with unchanged count")
	}
}
