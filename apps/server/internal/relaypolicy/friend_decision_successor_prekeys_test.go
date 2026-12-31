package relaypolicy

import (
	"context"
	"database/sql"
	"strings"
	"testing"
)

func TestSuccessorPreKeyReservationRetainsBothOneTimeIdentifiers(t *testing.T) {
	ctx := context.Background()
	db := newGrantTestDB(t)
	if err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		return InstallFriendDecisionSuccessorPreKeySchema(ctx, tx)
	}); err != nil {
		t.Fatal(err)
	}
	id := func(c string) string { return strings.Repeat(c, 64) }
	insert := func(epoch, ec, pq int64) error {
		_, err := db.ExecContext(ctx, `INSERT INTO main.relay_friend_decision_successor_prekeys
			(relay_id,generation_id,requester_id,request_id,request_digest,epoch,decision_head_digest,
			successor_device_id,requester_device_id,requester_grant_id,successor_grant_id,
			requester_roster_head,successor_roster_head,ec_prekey_id,pq_prekey_id,operation_id,expires_at_ms)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			id("a"), id("b"), id("c"), id("d"), id("e"), epoch, id("f"), id("1"), id("2"),
			"requester-grant", "successor-grant", id("3"), id("4"), ec, pq, id("5"), 1000)
		return err
	}
	if err := insert(2, 1, 2); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range [][3]int64{{3, 3, 2}, {4, 1, 4}, {5, 4294967296, 5}, {6, 6, 4294967296}} {
		if err := insert(candidate[0], candidate[1], candidate[2]); err == nil {
			t.Fatalf("reused or out-of-range one-time prekey accepted: %+v", candidate)
		}
	}
	if err := insert(3, 3, 4); err != nil {
		t.Fatalf("independent pair rejected: %v", err)
	}
}
