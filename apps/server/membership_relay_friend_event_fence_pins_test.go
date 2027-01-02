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
	original.Version = 1
	requestFrame, err := signatureFrame("pawtalk-friends-preaccept-request-commitment-v1",
		original.RelayID, original.GenerationID, original.RequestID, original.RequestDigest,
		original.RequesterID, original.RequesterRoot, original.RecipientID,
		original.RecipientDeviceID, strconv.FormatInt(original.ExpiresAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	requestSignature := ed25519.Sign(requesterRoot, requestFrame)
	original.Signature = base64.RawURLEncoding.EncodeToString(requestSignature)
	rawOriginal, _ := json.Marshal(original)
	requestHash := sha256.New()
	_, _ = requestHash.Write(requestFrame)
	_, _ = requestHash.Write(requestSignature)
	verifiedOriginalDigest := hex.EncodeToString(requestHash.Sum(nil))
	write, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := write.ExecContext(ctx, `CREATE TABLE main.relay_friend_request_addresses (
		relay_id TEXT NOT NULL,generation_id TEXT NOT NULL,requester_id TEXT NOT NULL,
		request_id TEXT NOT NULL,recipient_id TEXT NOT NULL,recipient_device_id TEXT NOT NULL,
		requester_device_id TEXT NOT NULL,requester_grant_id TEXT NOT NULL,
		sender_signal_proof TEXT NOT NULL,
		PRIMARY KEY(relay_id,generation_id,requester_id,request_id)) STRICT`); err != nil {
		t.Fatal(err)
	}
	if _, err := write.ExecContext(ctx, `INSERT INTO main.relay_friend_request_addresses VALUES(?,?,?,?,?,?,?,?,?)`,
		scope.RelayID, scope.GenerationID, fence.RequesterID, fence.RequestID,
		fence.RecipientID, device.DeviceID, requesterDevice.DeviceID, "grant_1", "{}"); err != nil {
		t.Fatal(err)
	}
	pendingHead := base
	pendingHead.Epoch, pendingHead.Phase, pendingHead.HeadDigest = 0, "PENDING", verifiedOriginalDigest
	if err := relaypolicy.InsertFriendDecisionPending(ctx, write, scope, pendingHead, string(rawOriginal)); err != nil {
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
	protectedFence := fence
	protectedFence.DecisionHeadDigest = transfer.Predecessor
	protectedFence.PredecessorHeadDigest = verifiedOriginalDigest
	protectedFence.DecisionOriginProtocol, protectedFence.DecisionEpoch = 6, 1
	protectedFence.AudienceCount, protectedFence.ReceiptCount = 1, 0
	protectedFence.Phase, protectedFence.CommittedAtMS = "PENDING", 0
	protectedFence.ReceiptsRoot = relaypolicy.EmptyFriendDecisionEventReceiptsRoot
	audienceJSON, _ := json.Marshal([]string{device.DeviceID})
	protectedFence.AudienceDigest = friendEventFenceHash(
		"pawtalk-friends-preaccept-event-fence-audience-v1\x00", audienceJSON)
	exactScope := friendEventFenceScope{RelayID: scope.RelayID, GenerationID: scope.GenerationID,
		RequesterProfileID: fence.RequesterID, RequesterDeviceID: requesterDevice.DeviceID,
		RecipientProfileID: fence.RecipientID, RequestID: fence.RequestID,
		RequestDigest: fence.RequestDigest, DecisionEpoch: 1,
		DecisionHeadDigest: transfer.Predecessor, EventDigest: fence.EventDigest,
		AudienceDigest: protectedFence.AudienceDigest}
	protectedFence.ScopeDigest = friendEventFenceHash(
		"pawtalk-friends-preaccept-event-fence-scope-v1\x00", friendEventFenceScopeJSON(exactScope))
	requesterCommitment := friendEventFenceRequesterCommitment{Version: 1,
		ScopeDigest: protectedFence.ScopeDigest, EventDigest: fence.EventDigest,
		AudienceDigest:     protectedFence.AudienceDigest,
		DecisionHeadDigest: protectedFence.DecisionHeadDigest,
		RequesterDeviceID:  requesterDevice.DeviceID,
		IssuedAtMS:         1800000004000, ExpiresAtMS: 1800000010000}
	commitmentFrame, err := signatureFrame("pawtalk-friends-preaccept-event-fence-requester-v1", "1",
		requesterCommitment.ScopeDigest, requesterCommitment.EventDigest,
		requesterCommitment.AudienceDigest, requesterCommitment.DecisionHeadDigest,
		requesterCommitment.RequesterDeviceID,
		strconv.FormatInt(requesterCommitment.IssuedAtMS, 10),
		strconv.FormatInt(requesterCommitment.ExpiresAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	requesterCommitment.Signature = base64.RawURLEncoding.EncodeToString(
		ed25519.Sign(requesterWriter, commitmentFrame))
	protectedChain := mixed
	protectedChain.Transfers = []friendEventFenceTypedTransfer{}
	protectedChainJSON, _ := json.Marshal(protectedChain)
	protectedEvidence := friendEventFenceEvidence{Version: 1,
		RequesterCommitment: requesterCommitment,
		DecisionChain:       protectedChainJSON,
		Holders:             []friendEventFenceHolder{{DeviceID: device.DeviceID, DeviceKey: device.DeviceKey}}}
	protectedEvidenceJSON, _ := json.Marshal(protectedEvidence)
	protectedFence.EvidenceJSON = string(protectedEvidenceJSON)
	if err := relaypolicy.InsertFriendDecisionEventFence(ctx, write, scope, protectedFence); err != nil {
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
	frozen.DecisionEpoch, frozen.AudienceCount = 1, 1
	frozenHolders, err := readFriendEventFencePinnedHolders(ctx, read, scope, frozen)
	if err != nil || len(frozenHolders) != 1 || frozenHolders[0].DeviceID != device.DeviceID {
		t.Fatal("late handoff changed frozen audience", err)
	}
	protected, err := inspectFriendEventFenceProtectedRead(ctx, read, scope,
		fence.RequesterID, fence.RequestID, fence.EventDigest, time.UnixMilli(1800000005000))
	if err != nil || protected.Phase != "PENDING" ||
		protected.FrozenHeadDigest != transfer.Predecessor ||
		protected.CurrentHeadDigest != edge.SuccessorHead {
		t.Fatal("signed protected Host read rejected", err, protected)
	}
	if _, err := inspectFriendEventFenceProtectedRead(ctx, read, scope,
		fence.RequesterID, fence.RequestID, fence.EventDigest, time.UnixMilli(1800000011000)); err == nil {
		t.Fatal("expired PENDING event accepted")
	}
	if !verifyFriendEventFenceLineageToCurrent(ctx, read, scope, frozen, original, current) {
		t.Fatal("signed protected lineage to current head rejected")
	}
	broken := current
	broken.HeadDigest = strings.Repeat("0", 64)
	if verifyFriendEventFenceLineageToCurrent(ctx, read, scope, frozen, original, broken) {
		t.Fatal("wrong current Host head accepted through lineage")
	}
	_ = read.Rollback()
	// A broker ACK is insufficient. Only the original holder's signed
	// application receipt can complete the frozen historical audience.
	application := friendEventFenceReceipt{Version: 1,
		ScopeDigest: protectedFence.ScopeDigest, RecipientDeviceID: device.DeviceID,
		EventID: strings.Repeat("7", 64), ReceiptID: strings.Repeat("8", 64),
		IssuedAtMS: 1800000005000, ExpiresAtMS: 1800000009000}
	receiptFrame, err := signatureFrame("pawtalk-friends-preaccept-event-fence-receipt-v1",
		application.ScopeDigest, application.RecipientDeviceID, application.EventID,
		application.ReceiptID, strconv.FormatInt(application.IssuedAtMS, 10),
		strconv.FormatInt(application.ExpiresAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	application.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(writer, receiptFrame))
	protectedEvidence.Holders[0].Receipt = &application
	completeJSON, err := json.Marshal(protectedEvidence)
	if err != nil {
		t.Fatal(err)
	}
	receiptsJSON, err := json.Marshal([]friendEventFenceReceipt{application})
	if err != nil {
		t.Fatal(err)
	}
	completeFence := protectedFence
	completeFence.Phase, completeFence.ReceiptCount = "COMPLETE", 1
	completeFence.ReceiptsRoot = friendEventFenceHash(friendEventFencePartialDomain, receiptsJSON)
	completeFence.EvidenceJSON, completeFence.CommittedAtMS = string(completeJSON), 1800000006000
	write, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.AdvanceFriendDecisionEventFence(ctx, write, scope,
		protectedFence, completeFence); err != nil {
		t.Fatal(err)
	}
	if err := write.Commit(); err != nil {
		t.Fatal(err)
	}
	read, err = db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	completeRead, err := inspectFriendEventFenceProtectedRead(ctx, read, scope,
		fence.RequesterID, fence.RequestID, fence.EventDigest, time.UnixMilli(1800000007000))
	if err != nil || completeRead.Phase != "COMPLETE" || completeRead.ReceiptCount != 1 ||
		completeRead.ReceiptsRoot != completeFence.ReceiptsRoot {
		t.Fatal("signed complete historical audience rejected", err, completeRead)
	}
	_ = read.Rollback()
	var hostSecret [32]byte
	for i := range hostSecret {
		hostSecret[i] = byte(i + 1)
	}
	hostPrivate := ed25519.NewKeyFromSeed(bytesRepeated(0x71, 32))
	hostPublic := hostPrivate.Public().(ed25519.PublicKey)
	binding := relayHostBinding{Project: "pawtalk-012345abcdef", RelayID: scope.RelayID,
		Generation: scope.GenerationID, RuntimeID: strings.Repeat("c", 32)}
	hostScope := relayCommunityAuthorityScope{Project: binding.Project,
		ServerID: strings.Repeat("d", 32), CutoverDigest: strings.Repeat("e", 64),
		RelayID: scope.RelayID, GenerationID: scope.GenerationID}
	hostHead := relayHostAuthorityHead{Revision: 10, Operation: strings.Repeat("f", 64),
		Digest: strings.Repeat("1", 64)}
	hostLineage := &relayFriendDecisionHostLineage{
		PredecessorHead: relayHostAuthorityHead{Revision: 8, Operation: strings.Repeat("2", 64),
			Digest: strings.Repeat("3", 64)},
		TransitionHead: relayHostAuthorityHead{Revision: 9, Operation: strings.Repeat("4", 64),
			Digest: strings.Repeat("5", 64)}, ApprovalDigest: strings.Repeat("6", 64)}
	readComplete := func() (friendEventFenceProtectedRead, error) {
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return friendEventFenceProtectedRead{}, err
		}
		defer tx.Rollback()
		return inspectFriendEventFenceProtectedRead(ctx, tx, scope,
			fence.RequesterID, fence.RequestID, fence.EventDigest, time.UnixMilli(1800000007000))
	}
	exchangeComplete := func(_ context.Context, wire []byte) ([]byte, error) {
		var outer struct {
			Operation string                    `json:"operation"`
			Request   friendEventFenceLiveFrame `json:"request"`
		}
		if json.Unmarshal(wire, &outer) != nil {
			return nil, errFriendEventFenceOutcome
		}
		if outer.Operation == friendEventFenceLiveBeginOperation {
			response := friendEventFenceLiveBeginResponse{Version: 1, Nonce: outer.Request.Nonce,
				Challenge: strings.Repeat("7", 64), ExpiresAtMS: outer.Request.IssuedAtMS + 4000}
			var err error
			response.MAC, err = response.mac(hostSecret, outer.Request)
			if err != nil {
				return nil, err
			}
			return json.Marshal(response)
		}
		if outer.Operation != friendEventFenceLiveFinishOperation {
			return nil, errFriendEventFenceOutcome
		}
		response := friendEventFenceLiveFinishResponse{Version: 1, Nonce: outer.Request.Nonce,
			Challenge: outer.Request.Challenge, EvidenceDigest: outer.Request.EvidenceDigest}
		var err error
		response.MAC, err = response.mac(hostSecret, outer.Request)
		if err != nil {
			return nil, err
		}
		outcome := friendEventFenceOutcome{Schema: 1, Scope: hostScope, Head: hostHead,
			Lineage: hostLineage, RequesterID: fence.RequesterID, RequestID: fence.RequestID,
			EventDigest: fence.EventDigest, DecisionHeadDigest: completeRead.FrozenHeadDigest,
			CurrentDecisionHeadDigest: completeRead.CurrentHeadDigest,
			AudienceDigest:            completeRead.AudienceDigest, AudienceCount: 1, ReceiptCount: 1,
			ReceiptsRoot: completeRead.ReceiptsRoot, EvidenceDigest: completeRead.EvidenceDigest,
			ClientNonce: outer.Request.Nonce, IssuedAtMS: outer.Request.IssuedAtMS,
			ExpiresAtMS: outer.Request.ExpiresAtMS, IssuerKeyID: publicKeyID(hostPublic)}
		frame, err := outcome.frame()
		if err != nil {
			return nil, err
		}
		outcome.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(hostPrivate, frame))
		return json.Marshal(struct {
			Version        int                     `json:"version"`
			Nonce          string                  `json:"nonce"`
			Challenge      string                  `json:"challenge"`
			EvidenceDigest string                  `json:"evidenceDigest"`
			MAC            string                  `json:"mac"`
			Outcome        friendEventFenceOutcome `json:"outcome"`
		}{response.Version, response.Nonce, response.Challenge, response.EvidenceDigest, response.MAC, outcome})
	}
	gotRead, gotOutcome, err := exchangeFriendEventFenceLiveProtectedOutcome(ctx,
		binding, hostScope, hostHead, hostLineage, fence.RequesterID, fence.RequestID,
		fence.EventDigest, strings.Repeat("0", 64), hostSecret, hostPublic, func() time.Time { return time.UnixMilli(1800000007000) },
		readComplete, exchangeComplete)
	if err != nil || gotRead != completeRead || gotOutcome.ReceiptCount != 1 ||
		gotOutcome.ReceiptsRoot != completeFence.ReceiptsRoot {
		t.Fatal("protected DB/Host complete round trip rejected", err, gotRead, gotOutcome)
	}
	protectedFence = completeFence
	closedFence := protectedFence
	closedFence.Phase, closedFence.CommittedAtMS = "CLOSED", 1800000010001
	write, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.AdvanceFriendDecisionEventFence(ctx, write, scope,
		protectedFence, closedFence); err != nil {
		t.Fatal(err)
	}
	if err := write.Commit(); err != nil {
		t.Fatal(err)
	}
	read, err = db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	closedRead, err := inspectFriendEventFenceProtectedRead(ctx, read, scope,
		fence.RequesterID, fence.RequestID, fence.EventDigest, time.UnixMilli(1800000011000))
	if err != nil || closedRead.Phase != "CLOSED" || closedRead.ReceiptsRoot != protectedFence.ReceiptsRoot {
		t.Fatal("expired CLOSED tombstone lost static proof", err, closedRead)
	}
	_ = read.Rollback()
	write, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.InsertFriendDecisionRosterPin(ctx, write, scope,
		relaypolicy.FriendDecisionRosterPin{RequesterID: fence.RequesterID,
			RequestID: fence.RequestID, EventDigest: fence.EventDigest,
			ProfileID: fence.RecipientID, DeviceID: toDevice.DeviceID,
			DeviceKey: toDevice.DeviceKey, RosterHead: verified.head,
			RosterProofJSON: string(encoded), OriginProtocol: 7, DecisionEpoch: 1}); err != nil {
		t.Fatal(err)
	}
	if err := write.Commit(); err != nil {
		t.Fatal(err)
	}
	read, err = db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readFriendEventFencePinnedHolders(ctx, read, scope, frozen); err == nil {
		t.Fatal("forged same-epoch audience expansion accepted")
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
