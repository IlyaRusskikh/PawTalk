package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
	"pawtalk/server/internal/relaypolicy"
)

func TestFriendDecisionV7HoldersRequirePinnedSignedGenesis(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64),
		GenerationID: strings.Repeat("b", 64)}
	now := time.UnixMilli(1800000000000)
	root := ed25519.NewKeyFromSeed(bytesRepeated(0x31, 32))
	holder := ed25519.NewKeyFromSeed(bytesRepeated(0x32, 32))
	successor := ed25519.NewKeyFromSeed(bytesRepeated(0x33, 32))
	rosterProof := signTestRelayRoster(t, root, holder, verifiedRelayRoster{}, now, successor)
	roster := storedRelayRoster{verifiedRelayRoster: verifiedTestRelayRoster(t, rosterProof)}
	current := relaypolicy.FriendDecisionHead{RequesterID: strings.Repeat("1", 64),
		RequestID: strings.Repeat("2", 64), RequestDigest: strings.Repeat("3", 64),
		RecipientID:     roster.profileID,
		CurrentDeviceID: publicKeyID(holder.Public().(ed25519.PublicKey)),
		Epoch:           1, Phase: "ACTIVE"}
	genesis := relayFriendDecisionV7Genesis{Version: 2, OriginProtocol: 7,
		Scope: relayFriendDecisionGenesisScope{LocalProfileID: current.RecipientID,
			PeerProfileID: current.RequesterID, RequestID: current.RequestID,
			RequestDigest: current.RequestDigest},
		HolderDeviceID:  current.CurrentDeviceID,
		HolderDeviceKey: base64.RawURLEncoding.EncodeToString(holder.Public().(ed25519.PublicKey)),
		RosterHead:      roster.head, IssuedAtMS: now.UnixMilli(),
		ExpiresAtMS: now.Add(time.Minute).UnixMilli()}
	scopeJSON, _ := json.Marshal([]string{genesis.Scope.LocalProfileID, genesis.Scope.PeerProfileID,
		genesis.Scope.RequestID, genesis.Scope.RequestDigest})
	frame, err := relayFriendDecisionV7Frame("genesis", 0, string(scopeJSON),
		genesis.HolderDeviceID, genesis.HolderDeviceKey, genesis.RosterHead,
		strconv.FormatInt(genesis.IssuedAtMS, 10), strconv.FormatInt(genesis.ExpiresAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	genesis.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(holder, frame))
	genesisRaw, _ := json.Marshal(genesis)
	pending := current
	pending.Phase, pending.Epoch = "PENDING", 0
	current.HeadDigest, err = verifyFriendDecisionV7Genesis(genesisRaw, pending, roster,
		now.UnixMilli(), now.Add(time.Minute).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	original := relayFriendRequestCommitment{RecipientDeviceID: current.CurrentDeviceID,
		ExpiresAtMS: now.Add(time.Minute).UnixMilli()}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := relaypolicy.InstallFriendDecisionRosterPinsSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.InstallFriendDecisionHeadSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.InstallFriendDecisionLineageSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if _, err := readVerifiedFriendDecisionV7Holders(ctx, tx, scope, current, original,
		genesisRaw); err == nil {
		t.Fatal("unsigned absent roster pin admitted a holder")
	}
	encoded, _ := json.Marshal(rosterProof)
	if err := relaypolicy.StoreFriendDecisionRosterProof(ctx, tx, scope,
		current.RecipientID, roster.head, string(encoded)); err != nil {
		t.Fatal(err)
	}
	holders, err := readVerifiedFriendDecisionV7Holders(ctx, tx, scope, current, original,
		genesisRaw)
	if err != nil || len(holders) != 1 || holders[0].DeviceID != current.CurrentDeviceID ||
		holders[0].DeviceKey != genesis.HolderDeviceKey {
		t.Fatalf("verified genesis holders = %+v, %v", holders, err)
	}
	requester := ed25519.NewKeyFromSeed(bytesRepeated(0x34, 32))
	original.RequesterRoot = base64.RawURLEncoding.EncodeToString(requester.Public().(ed25519.PublicKey))
	transfer := relayFriendDecisionV7Transfer{Version: 2, OriginProtocol: 7,
		PredecessorProtocol: 7, Scope: genesis.Scope, FromEpoch: 1, ToEpoch: 2,
		FromDeviceID: genesis.HolderDeviceID,
		ToDeviceID:   publicKeyID(successor.Public().(ed25519.PublicKey)),
		ToDeviceKey:  base64.RawURLEncoding.EncodeToString(successor.Public().(ed25519.PublicKey)),
		RosterHead:   roster.head, Predecessor: current.HeadDigest,
		IssuedAtMS: now.UnixMilli(), ExpiresAtMS: now.Add(time.Minute).UnixMilli()}
	frame, err = relayFriendDecisionV7Frame("transfer", 7, string(scopeJSON), "1", "2",
		transfer.FromDeviceID, transfer.ToDeviceID, transfer.ToDeviceKey, transfer.RosterHead,
		transfer.Predecessor, strconv.FormatInt(transfer.IssuedAtMS, 10),
		strconv.FormatInt(transfer.ExpiresAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	transfer.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(holder, frame))
	transferRaw, _ := json.Marshal(transfer)
	transferSum := sha256.Sum256(transferRaw)
	transferDigest := hex.EncodeToString(transferSum[:])
	ack := relayFriendDecisionV7RequesterAck{Version: 2, OriginProtocol: 7,
		PredecessorProtocol: 7, Kind: "handoff-ack", RequestID: current.RequestID,
		RequestDigest: current.RequestDigest, IntentDigest: transferDigest,
		FromEpoch: 1, ToEpoch: 2, FromDeviceID: transfer.FromDeviceID,
		ToDeviceID: transfer.ToDeviceID, Predecessor: transfer.Predecessor,
		IssuedAtMS: now.UnixMilli()}
	frame, err = relayFriendDecisionV7AckFrame(7, ack.RequestID, ack.RequestDigest,
		ack.IntentDigest, "1", "2", ack.FromDeviceID, ack.ToDeviceID,
		ack.Predecessor, strconv.FormatInt(ack.IssuedAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	ack.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(requester, frame))
	ackRaw, _ := json.Marshal(ack)
	ackSum := sha256.Sum256(ackRaw)
	ackDigest := hex.EncodeToString(ackSum[:])
	confirmation := relayFriendDecisionV7Confirmation{Version: 2, OriginProtocol: 7,
		PredecessorProtocol: 7, Scope: genesis.Scope, TransferDigest: transferDigest,
		RequesterAckDigest: ackDigest, DeviceID: transfer.ToDeviceID, IssuedAtMS: now.UnixMilli()}
	frame, err = relayFriendDecisionV7Frame("confirm", 7, string(scopeJSON),
		confirmation.TransferDigest, confirmation.RequesterAckDigest, confirmation.DeviceID,
		strconv.FormatInt(confirmation.IssuedAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	confirmation.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(successor, frame))
	confirmationRaw, _ := json.Marshal(confirmation)
	confirmationSum := sha256.Sum256(confirmationRaw)
	confirmationDigest := hex.EncodeToString(confirmationSum[:])
	edge := relaypolicy.FriendDecisionLineage{RequesterID: current.RequesterID,
		RequestID: current.RequestID, RequestDigest: current.RequestDigest,
		RecipientID: current.RecipientID, FromEpoch: 1, ToEpoch: 2,
		PredecessorHead: current.HeadDigest, SuccessorHead: confirmationDigest,
		OriginProtocol: 7, PredecessorProtocol: 7, TransferDigest: transferDigest,
		RequesterAckDigest: ackDigest, ConfirmationDigest: confirmationDigest,
		RosterHead: roster.head, IntentJSON: string(transferRaw),
		RequesterAckJSON: string(ackRaw), ConfirmationJSON: string(confirmationRaw)}
	edge.ProofDigest = edge.CanonicalProofDigest(scope)
	_, err = tx.ExecContext(ctx, `INSERT INTO relay_friend_decision_lineage
		(relay_id,generation_id,requester_id,request_id,request_digest,recipient_id,
		from_epoch,to_epoch,predecessor_head,successor_head,origin_protocol,predecessor_protocol,
		transfer_digest,requester_ack_digest,confirmation_digest,roster_head,
		intent_json,requester_ack_json,confirmation_json,proof_digest)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		scope.RelayID, scope.GenerationID, edge.RequesterID, edge.RequestID,
		edge.RequestDigest, edge.RecipientID, edge.FromEpoch, edge.ToEpoch,
		edge.PredecessorHead, edge.SuccessorHead, edge.OriginProtocol,
		edge.PredecessorProtocol, edge.TransferDigest, edge.RequesterAckDigest,
		edge.ConfirmationDigest, edge.RosterHead, edge.IntentJSON,
		edge.RequesterAckJSON, edge.ConfirmationJSON, edge.ProofDigest)
	if err != nil {
		t.Fatal(err)
	}
	current.Epoch, current.CurrentDeviceID, current.HeadDigest = 2, transfer.ToDeviceID, confirmationDigest
	holders, err = readVerifiedFriendDecisionV7Holders(ctx, tx, scope, current, original, genesisRaw)
	if err != nil || len(holders) != 2 || holders[0].DeviceID == holders[1].DeviceID {
		t.Fatalf("verified two-holder chain = %+v, %v", holders, err)
	}
	current.HeadDigest = strings.Repeat("f", 64)
	if _, err := readVerifiedFriendDecisionV7Holders(ctx, tx, scope, current, original,
		genesisRaw); err == nil {
		t.Fatal("foreign current head admitted historical holder")
	}
	current.HeadDigest = confirmationDigest
	if _, err := tx.ExecContext(ctx, `DELETE FROM relay_friend_decision_lineage
		WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=? AND from_epoch=1`,
		scope.RelayID, scope.GenerationID, current.RequesterID, current.RequestID); err != nil {
		t.Fatal(err)
	}
	if _, err := readVerifiedFriendDecisionV7Holders(ctx, tx, scope, current, original,
		genesisRaw); err == nil {
		t.Fatal("missing signed transfer edge admitted incomplete historical audience")
	}
}
