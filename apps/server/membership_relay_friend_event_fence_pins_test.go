package main

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
	"pawtalk/server/internal/relaypolicy"
)

func TestFriendEventFencePinnedHoldersRequireSignedProtectedRoster(t *testing.T) {
	ctx := t.Context()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	root := ed25519.NewKeyFromSeed(bytesRepeated(0x33, 32))
	writer := ed25519.NewKeyFromSeed(bytesRepeated(0x44, 32))
	proof := signTestRelayRoster(t, root, writer, verifiedRelayRoster{}, time.UnixMilli(1800000000000))
	verified := verifiedTestRelayRoster(t, proof)
	requesterRoot := ed25519.NewKeyFromSeed(bytesRepeated(0x55, 32))
	requesterWriter := ed25519.NewKeyFromSeed(bytesRepeated(0x66, 32))
	requesterProof := signTestRelayRoster(t, requesterRoot, requesterWriter,
		verifiedRelayRoster{}, time.UnixMilli(1800000000000))
	verifiedRequester := verifiedTestRelayRoster(t, requesterProof)
	requesterEncoded, err := json.Marshal(requesterProof)
	if err != nil {
		t.Fatal(err)
	}
	requesterDevice := requesterProof.Record.Devices[0]
	encoded, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	device := proof.Record.Devices[0]
	fence := relaypolicy.FriendDecisionEventFence{RequesterID: verifiedRequester.profileID,
		RequestID: strings.Repeat("2", 64), EventDigest: strings.Repeat("3", 64),
		RequesterDeviceID: requesterDevice.DeviceID, RecipientID: verified.profileID,
		DecisionEpoch: 1, AudienceCount: 1}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.InstallFriendDecisionEventFenceSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.InstallFriendDecisionRosterPinsSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.InstallFriendDecisionEvidenceBudget(ctx, tx, scope,
		relaypolicy.DeviceMailboxBudgetSplitApproval{AuthorityEvidenceBytes: 65536,
			DecisionDigest: strings.Repeat("c", 64)}); err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.InsertFriendDecisionRosterPin(ctx, tx, scope,
		relaypolicy.FriendDecisionRosterPin{RequesterID: fence.RequesterID,
			RequestID: fence.RequestID, EventDigest: fence.EventDigest,
			ProfileID: verified.profileID, DeviceID: device.DeviceID, DeviceKey: device.DeviceKey,
			RosterHead: verified.head, RosterProofJSON: string(encoded),
			OriginProtocol: 6, DecisionEpoch: 1}); err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.InsertFriendDecisionRosterPin(ctx, tx, scope,
		relaypolicy.FriendDecisionRosterPin{RequesterID: fence.RequesterID,
			RequestID: fence.RequestID, EventDigest: fence.EventDigest,
			ProfileID: verifiedRequester.profileID, DeviceID: requesterDevice.DeviceID,
			DeviceKey: requesterDevice.DeviceKey, RosterHead: verifiedRequester.head,
			RosterProofJSON: string(requesterEncoded), OriginProtocol: 6, DecisionEpoch: 1}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	read, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	holders, err := readFriendEventFencePinnedHolders(ctx, read, scope, fence)
	_ = read.Rollback()
	if err != nil || len(holders) != 1 || holders[0].DeviceID != device.DeviceID ||
		holders[0].DeviceKey != device.DeviceKey {
		t.Fatal("signed pin rejected", err, holders)
	}
	read, err = db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	requesterKey, err := readFriendEventFencePinnedRequester(ctx, read, scope, fence)
	_ = read.Rollback()
	if err != nil || requesterKey != requesterDevice.DeviceKey {
		t.Fatal("protected requester pin rejected", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE relay_friend_decision_roster_pins
		SET roster_proof_json='{"version":2}'`); err != nil {
		t.Fatal(err)
	}
	read, err = db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readFriendEventFencePinnedHolders(ctx, read, scope, fence); err == nil {
		t.Fatal("tampered protected roster accepted")
	}
	_ = read.Rollback()
}
