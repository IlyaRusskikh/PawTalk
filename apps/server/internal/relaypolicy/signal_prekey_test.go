package relaypolicy

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRelaySignalPreKeyPublicationRetainsBothIDs(t *testing.T) {
	db, now, scope, _, _ := newFriendCodeFixture(t)
	profileID := strings.Repeat("a", 64)
	addFriendCodeGrant(t, db, now, "prekey-grant", profileID)
	addFriendCodeGrant(t, db, now, "other-prekey-grant", profileID)
	publication := SignalPreKeyPublication{
		ProfileID: profileID, DeviceID: strings.Repeat("b", 64), RosterHead: strings.Repeat("c", 64),
		GrantID: "prekey-grant", ECPreKeyID: 0, PQPreKeyID: 0xffffffff,
		ExpiresAtMS: now.Add(10 * time.Minute).UnixMilli(), Proof: `{"synthetic":true}`,
	}
	record := func(scope FriendCodeScope, at time.Time, proposal SignalPreKeyPublication, maxTotal, maxPerDevice int,
		wantInserted bool, wantErr error) {
		t.Helper()
		ctx := t.Context()
		var inserted bool
		err := grantTxn(ctx, db, func(tx *sql.Tx) error {
			var err error
			inserted, err = RecordSignalPreKey(ctx, tx, scope, at, proposal, maxTotal, maxPerDevice)
			return err
		})
		if inserted != wantInserted || !errors.Is(err, wantErr) {
			t.Fatalf("record inserted=%t, err=%v; want inserted=%t, err=%v", inserted, err, wantInserted, wantErr)
		}
	}
	record(scope, now, publication, 2, 1, true, nil)
	record(scope, now, publication, 1, 1, false, nil)

	changed := publication
	changed.RosterHead = strings.Repeat("d", 64)
	changed.GrantID = "other-prekey-grant"
	changed.PQPreKeyID = 17
	changed.ExpiresAtMS = now.Add(20 * time.Minute).UnixMilli()
	record(scope, now.Add(11*time.Minute), changed, 2, 1, false, ErrSignalPreKeyConflict)
	changed.ECPreKeyID, changed.PQPreKeyID = 19, publication.PQPreKeyID
	record(scope, now.Add(11*time.Minute), changed, 2, 1, false, ErrSignalPreKeyConflict)
	changed.PQPreKeyID = 17
	record(scope, now.Add(11*time.Minute), changed, 2, 1, false, ErrSignalPreKeyCapacity)

	sibling := publication
	sibling.DeviceID = strings.Repeat("e", 64)
	record(scope, now, sibling, 2, 1, true, nil)
	sibling.DeviceID = strings.Repeat("f", 64)
	record(scope, now, sibling, 2, 1, false, ErrSignalPreKeyCapacity)
	nextGeneration := scope
	nextGeneration.GenerationID = "generation-2"
	record(nextGeneration, now, sibling, 2, 1, true, nil)

	revokeTestGrant(t, db, now.Add(time.Second), Revocation{GrantID: publication.GrantID}, nil)
	record(scope, now.Add(time.Second), publication, 2, 1, false, ErrSignalPreKeyDenied)
}

func TestRelaySignalPreKeyPublicationValidatesGrantAndStorageBounds(t *testing.T) {
	db, now, scope, _, _ := newFriendCodeFixture(t)
	profileID := strings.Repeat("a", 64)
	addFriendCodeGrant(t, db, now, "prekey-grant", profileID)
	publication := SignalPreKeyPublication{
		ProfileID: profileID, DeviceID: strings.Repeat("b", 64), RosterHead: strings.Repeat("c", 64),
		GrantID: "prekey-grant", ECPreKeyID: 1, PQPreKeyID: 2,
		ExpiresAtMS: now.Add(time.Hour).UnixMilli(), Proof: `{"synthetic":true}`,
	}
	cases := []struct {
		name   string
		change func(*SignalPreKeyPublication)
	}{
		{"expired", func(row *SignalPreKeyPublication) { row.ExpiresAtMS = now.UnixMilli() }},
		{"past grant", func(row *SignalPreKeyPublication) { row.ExpiresAtMS++ }},
		{"grant belongs to another profile", func(row *SignalPreKeyPublication) { row.ProfileID = strings.Repeat("f", 64) }},
		{"unknown grant", func(row *SignalPreKeyPublication) { row.GrantID = "unissued" }},
		{"wrong roster encoding", func(row *SignalPreKeyPublication) { row.RosterHead = strings.Repeat("A", 64) }},
		{"invalid JSON", func(row *SignalPreKeyPublication) { row.Proof = "{!}" }},
		{"object required", func(row *SignalPreKeyPublication) { row.Proof = `[{}]` }},
		{"proof too large", func(row *SignalPreKeyPublication) {
			row.Proof = `{"text":"` + strings.Repeat("ü", MaxSignalPreKeyProofBytes/2) + `"}`
		}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			changed := publication
			test.change(&changed)
			ctx := t.Context()
			err := grantTxn(ctx, db, func(tx *sql.Tx) error {
				inserted, err := RecordSignalPreKey(ctx, tx, scope, now, changed, 2, 2)
				if inserted {
					t.Error("invalid row reported a successful insert")
				}
				return err
			})
			if !errors.Is(err, ErrSignalPreKeyDenied) {
				t.Fatalf("invalid row error = %v", err)
			}
		})
	}
	var count int
	if err := db.QueryRowContext(t.Context(), "SELECT count(*) FROM relay_signal_prekey_publications").Scan(&count); err != nil || count != 0 {
		t.Fatalf("invalid proposals left %d records, query error %v", count, err)
	}
}
