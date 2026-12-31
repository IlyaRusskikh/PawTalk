package main

import (
	"path/filepath"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestFriendDecisionSuccessorObserverRequiresPinnedAckAndExactCurrentBasis(t *testing.T) {
	store, err := openMembershipStore(filepath.Join(t.TempDir(), "membership.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	ctx := t.Context()
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.InstallFriendDecisionSuccessorPreKeySchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	value := func(c string) string { return strings.Repeat(c, 64) }
	scope := relaypolicy.FriendCodeScope{RelayID: value("a"), GenerationID: value("b")}
	current := relaypolicy.FriendDecisionHead{RequesterID: value("1"), RequestID: value("2"),
		RequestDigest: value("3"), RecipientID: value("4"), CurrentDeviceID: value("5"),
		Epoch: 1, HeadDigest: value("6"), Phase: "TRANSFERRING",
		PendingDigest: value("7"), AckDigest: value("8")}
	device, grant, requesterRoster, recipientRoster := value("9"), "successor-grant", value("c"), value("d")
	_, err = store.db.ExecContext(ctx, `INSERT INTO main.relay_friend_decision_successor_prekeys
		(relay_id,generation_id,requester_id,request_id,request_digest,epoch,decision_head_digest,
		successor_device_id,requester_device_id,requester_grant_id,successor_grant_id,
		requester_roster_head,successor_roster_head,ec_prekey_id,pq_prekey_id,operation_id,expires_at_ms)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, scope.RelayID, scope.GenerationID, current.RequesterID,
		current.RequestID, current.RequestDigest, 2, current.HeadDigest, device, value("e"),
		"requester-grant", grant, requesterRoster, recipientRoster, 41, 42, current.AckDigest, 2000)
	if err != nil {
		t.Fatal(err)
	}
	check := func(head relaypolicy.FriendDecisionHead, deviceID, grantID, requesterHead, recipientHead string, at int64) bool {
		t.Helper()
		tx, err := store.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		return relayFriendDecisionSuccessorObserver(ctx, tx, scope, head, deviceID, grantID,
			requesterHead, recipientHead, at)
	}
	if !check(current, device, grant, requesterRoster, recipientRoster, 1000) {
		t.Fatal("pinned pending successor denied")
	}
	for _, mutate := range []func(*relaypolicy.FriendDecisionHead){
		func(h *relaypolicy.FriendDecisionHead) { h.AckDigest = value("f") },
		func(h *relaypolicy.FriendDecisionHead) { h.HeadDigest = value("f") },
		func(h *relaypolicy.FriendDecisionHead) { h.Phase = "PENDING" },
	} {
		changed := current
		mutate(&changed)
		if check(changed, device, grant, requesterRoster, recipientRoster, 1000) {
			t.Fatal("unverified successor observed Host")
		}
	}
	if check(current, value("f"), grant, requesterRoster, recipientRoster, 1000) ||
		check(current, device, "other-grant", requesterRoster, recipientRoster, 1000) ||
		check(current, device, grant, value("f"), recipientRoster, 1000) ||
		check(current, device, grant, requesterRoster, value("f"), 1000) ||
		check(current, device, grant, requesterRoster, recipientRoster, 2000) {
		t.Fatal("foreign or expired successor observed Host")
	}
	active := current
	active.Epoch, active.Phase, active.HeadDigest, active.CurrentDeviceID = 2, "ACTIVE", value("f"), device
	active.PendingDigest, active.AckDigest = "", ""
	if !check(active, device, grant, requesterRoster, recipientRoster, 1000) {
		t.Fatal("confirmed successor denied")
	}
	active.CurrentDeviceID = value("f")
	if check(active, device, grant, requesterRoster, recipientRoster, 1000) {
		t.Fatal("reservation admitted an unconfirmed successor")
	}
	active.CurrentDeviceID, active.Epoch = device, 3
	if check(active, device, grant, requesterRoster, recipientRoster, 1000) {
		t.Fatal("historical holder admitted without a verified chain")
	}
}
