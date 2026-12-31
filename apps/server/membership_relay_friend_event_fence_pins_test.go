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
	successor := ed25519.NewKeyFromSeed(bytesRepeated(0x77, 32))
	proof := signTestRelayRoster(t, root, writer, verifiedRelayRoster{}, time.UnixMilli(1800000000000), successor)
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
	if err := relaypolicy.InstallFriendDecisionHeadSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.InstallFriendDecisionLineageSchema(ctx, tx); err != nil {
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
	mixed := friendEventFenceMixedChain{Version: 2, Scope: genesis.Scope,
		Genesis:   friendEventFenceTypedProof{OriginProtocol: 6, Proof: genesisJSON},
		Transfers: []friendEventFenceTypedTransfer{},
		Pending:   json.RawMessage("null"), Closure: json.RawMessage("null")}
	mixedJSON, _ := json.Marshal(mixed)
	fence.PredecessorHeadDigest = strings.Repeat("7", 64)
	if !verifyFriendEventFenceMixedChain(ctx, read, scope, fence, original,
		strings.Repeat("7", 64), mixedJSON, holders) {
		t.Fatal("typed F6 genesis rejected inside mixed chain")
	}
	mixed.Genesis.OriginProtocol = 7
	wrongMixedJSON, _ := json.Marshal(mixed)
	if verifyFriendEventFenceMixedChain(ctx, read, scope, fence, original,
		strings.Repeat("7", 64), wrongMixedJSON, holders) {
		t.Fatal("F6 genesis relabeled as F7")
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
	toDevice := relayRosterDevice{DeviceID: publicKeyID(successor.Public().(ed25519.PublicKey)),
		DeviceKey: base64.RawURLEncoding.EncodeToString(successor.Public().(ed25519.PublicKey))}
	write, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.InsertFriendDecisionRosterPin(ctx, write, scope,
		relaypolicy.FriendDecisionRosterPin{RequesterID: fence.RequesterID,
			RequestID: fence.RequestID, EventDigest: fence.EventDigest,
			ProfileID: fence.RecipientID, DeviceID: toDevice.DeviceID,
			DeviceKey: toDevice.DeviceKey, RosterHead: verified.head,
			RosterProofJSON: string(encoded), OriginProtocol: 7, DecisionEpoch: 2}); err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.InsertFriendDecisionRosterPin(ctx, write, scope,
		relaypolicy.FriendDecisionRosterPin{RequesterID: fence.RequesterID,
			RequestID: fence.RequestID, EventDigest: fence.EventDigest,
			ProfileID: fence.RequesterID, DeviceID: requesterDevice.DeviceID,
			DeviceKey: requesterDevice.DeviceKey, RosterHead: verifiedRequester.head,
			RosterProofJSON: string(requesterEncoded), OriginProtocol: 7, DecisionEpoch: 2}); err != nil {
		t.Fatal(err)
	}
	if err := write.Commit(); err != nil {
		t.Fatal(err)
	}
	transfer := relayFriendDecisionV7Transfer{Version: 2, OriginProtocol: 7,
		PredecessorProtocol: 6, Scope: genesis.Scope,
		FromEpoch: 1, ToEpoch: 2, FromDeviceID: device.DeviceID,
		ToDeviceID: toDevice.DeviceID, ToDeviceKey: toDevice.DeviceKey,
		RosterHead: verified.head, Predecessor: fence.DecisionHeadDigest,
		IssuedAtMS: 1800000001000, ExpiresAtMS: 1800000600000}
	frame, err := relayFriendDecisionV7Frame("transfer", 6, string(scopeJSON), "1", "2",
		transfer.FromDeviceID, transfer.ToDeviceID, transfer.ToDeviceKey, transfer.RosterHead,
		transfer.Predecessor, strconv.FormatInt(transfer.IssuedAtMS, 10),
		strconv.FormatInt(transfer.ExpiresAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	transfer.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(writer, frame))
	transferJSON, _ := json.Marshal(transfer)
	transferHash := sha256.Sum256(transferJSON)
	transferDigest := hex.EncodeToString(transferHash[:])
	ack := relayFriendDecisionV7RequesterAck{Version: 2, OriginProtocol: 7,
		PredecessorProtocol: 6, Kind: "handoff-ack", RequestID: fence.RequestID,
		RequestDigest: fence.RequestDigest, IntentDigest: transferDigest,
		FromEpoch: 1, ToEpoch: 2, FromDeviceID: transfer.FromDeviceID,
		ToDeviceID: transfer.ToDeviceID, Predecessor: transfer.Predecessor,
		IssuedAtMS: 1800000002000}
	frame, err = relayFriendDecisionV7AckFrame(6, ack.RequestID, ack.RequestDigest,
		ack.IntentDigest, "1", "2", ack.FromDeviceID, ack.ToDeviceID, ack.Predecessor,
		strconv.FormatInt(ack.IssuedAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	ack.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(requesterRoot, frame))
	ackJSON, _ := json.Marshal(ack)
	ackHash := sha256.Sum256(ackJSON)
	confirmation := relayFriendDecisionV7Confirmation{Version: 2, OriginProtocol: 7,
		PredecessorProtocol: 6, Scope: genesis.Scope, TransferDigest: transferDigest,
		RequesterAckDigest: hex.EncodeToString(ackHash[:]), DeviceID: toDevice.DeviceID,
		IssuedAtMS: 1800000003000}
	frame, err = relayFriendDecisionV7Frame("confirm", 6, string(scopeJSON),
		confirmation.TransferDigest, confirmation.RequesterAckDigest, confirmation.DeviceID,
		strconv.FormatInt(confirmation.IssuedAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	confirmation.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(successor, frame))
	confirmationJSON, _ := json.Marshal(confirmation)
	confirmedHash := sha256.Sum256(confirmationJSON)
	mixed.Genesis.OriginProtocol = 6
	mixed.Transfers = []friendEventFenceTypedTransfer{{OriginProtocol: 7,
		Intent: transferJSON, RequesterAck: ackJSON, Confirmation: confirmationJSON}}
	mixedJSON, _ = json.Marshal(mixed)
	fence.PredecessorHeadDigest = transfer.Predecessor
	fence.DecisionHeadDigest = hex.EncodeToString(confirmedHash[:])
	fence.DecisionOriginProtocol, fence.DecisionEpoch, fence.AudienceCount = 7, 2, 2
	read, err = db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	twoHolders, err := readFriendEventFencePinnedHolders(ctx, read, scope, fence)
	requesterKey, requesterErr := readFriendEventFencePinnedRequester(ctx, read, scope, fence)
	if requesterErr != nil || requesterKey != requesterDevice.DeviceKey {
		t.Fatal("same requester key under a second signed epoch rejected", requesterErr)
	}
	if err != nil || len(twoHolders) != 2 || !verifyFriendEventFenceMixedChain(ctx, read,
		scope, fence, original, strings.Repeat("7", 64), mixedJSON, twoHolders) {
		t.Fatal("signed F6 to F7 handoff rejected", err)
	}
	mixed.Transfers[0].OriginProtocol = 6
	wrongMixedJSON, _ = json.Marshal(mixed)
	if verifyFriendEventFenceMixedChain(ctx, read, scope, fence, original,
		strings.Repeat("7", 64), wrongMixedJSON, twoHolders) {
		t.Fatal("typed F7 transfer relabeled as F6")
	}
	mixed.Transfers[0].OriginProtocol = 7
	transfer.PredecessorProtocol = 7
	wrongTransferJSON, _ := json.Marshal(transfer)
	mixed.Transfers[0].Intent = wrongTransferJSON
	wrongMixedJSON, _ = json.Marshal(mixed)
	if verifyFriendEventFenceMixedChain(ctx, read, scope, fence, original,
		strings.Repeat("7", 64), wrongMixedJSON, twoHolders) {
		t.Fatal("F6 predecessor accepted with F7 signature domain")
	}
	mixed.Transfers[0].Intent = transferJSON
	wrongHead = fence
	wrongHead.PredecessorHeadDigest = strings.Repeat("0", 64)
	if verifyFriendEventFenceMixedChain(ctx, read, scope, wrongHead, original,
		strings.Repeat("7", 64), mixedJSON, twoHolders) {
		t.Fatal("wrong protected predecessor accepted")
	}
	_ = read.Rollback()
	base := relaypolicy.FriendDecisionHead{RequesterID: fence.RequesterID,
		RequestID: fence.RequestID, RequestDigest: fence.RequestDigest,
		RecipientID: fence.RecipientID, CurrentDeviceID: device.DeviceID,
		Epoch: 1, HeadDigest: transfer.Predecessor, Phase: "ACTIVE"}
	edge := relaypolicy.FriendDecisionLineage{RequesterID: fence.RequesterID,
		RequestID: fence.RequestID, RequestDigest: fence.RequestDigest,
		RecipientID: fence.RecipientID, FromEpoch: 1, ToEpoch: 2,
		PredecessorHead: transfer.Predecessor, SuccessorHead: fence.DecisionHeadDigest,
		OriginProtocol: 7, PredecessorProtocol: 6, TransferDigest: transferDigest,
		RequesterAckDigest: confirmation.RequesterAckDigest,
		ConfirmationDigest: fence.DecisionHeadDigest, RosterHead: verified.head,
		IntentJSON: string(transferJSON), RequesterAckJSON: string(ackJSON),
		ConfirmationJSON: string(confirmationJSON)}
	edge.ProofDigest = edge.CanonicalProofDigest(scope)
	write, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	pendingHead := base
	pendingHead.Epoch, pendingHead.Phase, pendingHead.HeadDigest = 0, "PENDING", strings.Repeat("7", 64)
	if err := relaypolicy.InsertFriendDecisionPending(ctx, write, scope, pendingHead, "{}"); err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.ConfirmFriendDecisionGenesis(ctx, write, scope, pendingHead, base.HeadDigest); err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.BeginFriendDecisionTransfer(ctx, write, scope, base, transferDigest); err != nil {
		t.Fatal(err)
	}
	base.Phase, base.PendingDigest = "TRANSFERRING", transferDigest
	if err := relaypolicy.RecordFriendDecisionAck(ctx, write, scope, base,
		confirmation.RequesterAckDigest); err != nil {
		t.Fatal(err)
	}
	base.AckDigest = confirmation.RequesterAckDigest
	if err := relaypolicy.InsertFriendDecisionLineage(ctx, write, scope, edge); err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.ConfirmFriendDecisionTransfer(ctx, write, scope, base,
		toDevice.DeviceID, edge.SuccessorHead); err != nil {
		t.Fatal(err)
	}
	if err := write.Commit(); err != nil {
		t.Fatal(err)
	}
	read, err = db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	current, _, err := relaypolicy.ReadFriendDecisionCommitment(ctx, read, scope,
		fence.RequesterID, fence.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	frozen := fence
	frozen.DecisionHeadDigest, frozen.DecisionOriginProtocol = transfer.Predecessor, 6
	frozen.DecisionEpoch = 1
	if !verifyFriendEventFenceLineageToCurrent(ctx, read, scope, frozen, original, current) {
		t.Fatal("signed protected lineage to current head rejected")
	}
	broken := current
	broken.HeadDigest = strings.Repeat("0", 64)
	if verifyFriendEventFenceLineageToCurrent(ctx, read, scope, frozen, original, broken) {
		t.Fatal("wrong current Host head accepted through lineage")
	}
	_ = read.Rollback()
	if _, err := db.ExecContext(ctx, `DELETE FROM relay_friend_decision_lineage`); err != nil {
		t.Fatal(err)
	}
	read, err = db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if verifyFriendEventFenceLineageToCurrent(ctx, read, scope, frozen, original, current) {
		t.Fatal("missing Host-projected lineage accepted")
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
