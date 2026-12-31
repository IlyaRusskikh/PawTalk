package main

import (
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
		RequestDigest: strings.Repeat("6", 64), DecisionOriginProtocol: 6,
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
	genesis := relayFriendDecisionGenesis{Version: 1,
		Scope: relayFriendDecisionGenesisScope{LocalProfileID: fence.RecipientID,
			PeerProfileID: fence.RequesterID, RequestID: fence.RequestID,
			RequestDigest: fence.RequestDigest},
		HolderDeviceID: device.DeviceID, HolderDeviceKey: device.DeviceKey,
		RosterHead: verified.head, IssuedAtMS: 1800000000000, ExpiresAtMS: 1800000600000}
	scopeJSON, _ := json.Marshal([]string{genesis.Scope.LocalProfileID,
		genesis.Scope.PeerProfileID, genesis.Scope.RequestID, genesis.Scope.RequestDigest})
	genesisFrame, err := relayFriendDecisionSignatureFrame(6, "genesis", string(scopeJSON),
		genesis.HolderDeviceID, genesis.HolderDeviceKey, genesis.RosterHead,
		strconv.FormatInt(genesis.IssuedAtMS, 10), strconv.FormatInt(genesis.ExpiresAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	genesis.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(writer, genesisFrame))
	genesisJSON, err := json.Marshal(genesis)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(genesisJSON)
	fence.DecisionHeadDigest = hex.EncodeToString(sum[:])
	chain := friendEventFenceF6Chain{Version: 1, Scope: genesis.Scope,
		Genesis: genesisJSON, Transfers: []friendEventFenceF6Transfer{},
		Pending: json.RawMessage("null"), Closure: json.RawMessage("null")}
	chainJSON, err := json.Marshal(chain)
	if err != nil {
		t.Fatal(err)
	}
	original := relayFriendRequestCommitment{RelayID: scope.RelayID, GenerationID: scope.GenerationID,
		RequesterID: fence.RequesterID, RecipientID: fence.RecipientID,
		RequestID: fence.RequestID, RequestDigest: fence.RequestDigest,
		RecipientDeviceID: device.DeviceID,
		RequesterRoot:     base64.RawURLEncoding.EncodeToString(requesterRoot.Public().(ed25519.PublicKey)),
		ExpiresAtMS:       1800000600000}
	read, err = db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if !verifyFriendEventFenceHistoricalF6Chain(ctx, read, scope, fence, original,
		strings.Repeat("7", 64), chainJSON, holders) {
		t.Fatal("signed historical F6 genesis rejected after expiry")
	}
	changed := genesis
	changed.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	changedJSON, _ := json.Marshal(changed)
	chain.Genesis = changedJSON
	changedChain, _ := json.Marshal(chain)
	if verifyFriendEventFenceHistoricalF6Chain(ctx, read, scope, fence, original,
		strings.Repeat("7", 64), changedChain, holders) {
		t.Fatal("forged historical F6 genesis accepted")
	}
	wrongOrigin := fence
	wrongOrigin.DecisionOriginProtocol = 7
	if verifyFriendEventFenceHistoricalF6Chain(ctx, read, scope, wrongOrigin, original,
		strings.Repeat("7", 64), chainJSON, holders) {
		t.Fatal("historical F6 chain accepted as new F7 edge")
	}
	wrongHead := fence
	wrongHead.DecisionHeadDigest = strings.Repeat("0", 64)
	if verifyFriendEventFenceHistoricalF6Chain(ctx, read, scope, wrongHead, original,
		strings.Repeat("7", 64), chainJSON, holders) {
		t.Fatal("wrong Host decision head accepted")
	}
	_ = read.Rollback()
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
