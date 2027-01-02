package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestFriendDecisionV7LeaseBasisUsesSignedOriginAndCurrentHolder(t *testing.T) {
	protected := newProtectedRelayEnrollmentTestFixture(t)
	fixture := &relaySessionTestFixture{store: protected.runtime.store, now: protected.clock, scope: protected.scope}
	ctx := t.Context()
	authority := protected.gate.authority
	predecessor := protected.initial
	for _, step := range []struct {
		protocol  int
		operation string
	}{{4, "d"}, {5, "e"}, {6, "f"}} {
		read, err := authority.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		var next relayHostAuthorityHead
		switch step.protocol {
		case 4:
			next, err = authority.planRelayPreacceptMigration(ctx, read, predecessor, strings.Repeat(step.operation, 64))
		case 5:
			next, err = authority.planRelayDecisionHeadMigration(ctx, read, predecessor, strings.Repeat(step.operation, 64))
		case 6:
			next, err = authority.planRelaySuccessorPreKeyMigration(ctx, read, predecessor, strings.Repeat(step.operation, 64))
		}
		_ = read.Rollback()
		if err != nil {
			t.Fatal(err)
		}
		switch step.protocol {
		case 4:
			err = authority.commitPreparedRelayPreacceptMigration(ctx, predecessor, next)
		case 5:
			err = authority.commitPreparedRelayDecisionHeadMigration(ctx, predecessor, next)
		case 6:
			err = authority.commitPreparedRelaySuccessorPreKeyMigration(ctx, predecessor, next)
		}
		if err != nil {
			t.Fatal(err)
		}
		predecessor = next
		authority.protocol = step.protocol
	}
	stream, err := relaypolicy.DeviceMailboxBrokerStreamID(fixture.scope)
	if err != nil {
		t.Fatal(err)
	}
	v2Stream, err := relaypolicy.DeviceMailboxBrokerStreamV2ID(fixture.scope)
	if err != nil {
		t.Fatal(err)
	}
	v1Budget := relaypolicy.DeviceMailboxBrokerBudget{StreamID: stream, MaxRecords: 2, MaxBytes: 4096,
		PayloadOverheadBytes: 10, MarkerBytes: 20}
	v2Budget := v1Budget
	v2Budget.StreamID = v2Stream
	budgetTx, err := authority.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = relaypolicy.ProvisionDeviceMailboxBrokerBudget(ctx, budgetTx, fixture.scope, v1Budget); err != nil {
		t.Fatal(err)
	}
	projection, err := authority.authorityDigest(ctx, budgetTx)
	if err != nil {
		t.Fatal(err)
	}
	f6Head := relayHostAuthorityHead{Revision: predecessor.Revision + 1, Operation: strings.Repeat("a", 64), Digest: projection}
	if _, err = budgetTx.ExecContext(ctx, `UPDATE relay_server_authority SET revision=?,operation=?,digest=? WHERE id=1`,
		f6Head.Revision, f6Head.Operation, f6Head.Digest); err != nil {
		t.Fatal(err)
	}
	if err = budgetTx.Commit(); err != nil {
		t.Fatal(err)
	}
	approved := relaypolicy.DeviceMailboxBudgetSplitApproval{PreviousV1: v1Budget, NextV1: v1Budget, V2: v2Budget,
		MailboxBytes: v1Budget.MaxBytes + v2Budget.MaxBytes, QueueMaxReservations: 4,
		QueueMaxRetainedReservations: 4, QueueMaxReservedBytes: 4096, FirstContactBytes: 512,
		TotalStoreBytes: v1Budget.MaxBytes + v2Budget.MaxBytes + 512, AuthorityEvidenceBytes: 65536}
	approved.DecisionDigest, err = relaypolicy.DeviceMailboxBudgetSplitDigest(fixture.scope, approved)
	if err != nil {
		t.Fatal(err)
	}
	read, err := authority.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	f7Head, err := authority.planRelayV2BudgetMigration(ctx, read, f6Head, strings.Repeat("b", 64), approved)
	_ = read.Rollback()
	if err != nil {
		t.Fatal(err)
	}
	if err = authority.commitPreparedRelayV2BudgetMigration(ctx, f6Head, f7Head, approved); err != nil {
		t.Fatal(err)
	}
	authority.protocol = 7
	requesterRoot := ed25519.NewKeyFromSeed(bytesRepeated(0x61, 32))
	requesterDevice := ed25519.NewKeyFromSeed(bytesRepeated(0x62, 32))
	holderRoot := ed25519.NewKeyFromSeed(bytesRepeated(0x63, 32))
	holderDevice := ed25519.NewKeyFromSeed(bytesRepeated(0x64, 32))
	successorDevice := ed25519.NewKeyFromSeed(bytesRepeated(0x65, 32))
	requesterProof := signTestRelayRoster(t, requesterRoot, requesterDevice, verifiedRelayRoster{}, fixture.now)
	holderProof := signTestRelayRoster(t, holderRoot, holderDevice, verifiedRelayRoster{}, fixture.now, successorDevice)
	requesterRoster := verifiedTestRelayRoster(t, requesterProof)
	holderRoster := verifiedTestRelayRoster(t, holderProof)
	observeTestRelayRoster(t, fixture, requesterRoster.profileID, requesterProof, relayRosterAccepted, nil)
	observeTestRelayRoster(t, fixture, holderRoster.profileID, holderProof, relayRosterAccepted, nil)
	requesterGrant, holderGrant := strings.Repeat("1", 64), strings.Repeat("2", 64)
	issueRelayRosterTestGrant(t, fixture, requesterGrant, requesterRoster.profileID)
	issueRelayRosterTestGrant(t, fixture, holderGrant, holderRoster.profileID)
	requestID, requestDigest := strings.Repeat("3", 64), strings.Repeat("4", 64)
	holderID := publicKeyID(holderDevice.Public().(ed25519.PublicKey))
	requesterID := publicKeyID(requesterDevice.Public().(ed25519.PublicKey))
	original := relayFriendRequestCommitment{Version: 1, RelayID: fixture.scope.RelayID,
		GenerationID: fixture.scope.GenerationID, RequestID: requestID, RequestDigest: requestDigest,
		RequesterID: requesterRoster.profileID, RequesterRoot: base64.RawURLEncoding.EncodeToString(requesterRoot.Public().(ed25519.PublicKey)),
		RecipientID: holderRoster.profileID, RecipientDeviceID: holderID,
		ExpiresAtMS: fixture.now.Add(time.Minute).UnixMilli()}
	frame, err := signatureFrame("pawtalk-friends-preaccept-request-commitment-v1", original.RelayID,
		original.GenerationID, original.RequestID, original.RequestDigest, original.RequesterID,
		original.RequesterRoot, original.RecipientID, original.RecipientDeviceID,
		strconv.FormatInt(original.ExpiresAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	original.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(requesterRoot, frame))
	originalRaw, _ := json.Marshal(original)
	_, originalDigest, err := verifyRelayFriendRequestCommitment(originalRaw, fixture.scope,
		original.RequesterID, original.RecipientID, original.RecipientDeviceID,
		original.RequestID, original.ExpiresAtMS)
	if err != nil {
		t.Fatal(err)
	}
	current := relaypolicy.FriendDecisionHead{RequesterID: original.RequesterID, RequestID: requestID,
		RequestDigest: requestDigest, RecipientID: original.RecipientID, CurrentDeviceID: holderID,
		Epoch: 1, Phase: "ACTIVE"}
	genesis := relayFriendDecisionV7Genesis{Version: 2, OriginProtocol: 7,
		Scope: relayFriendDecisionGenesisScope{LocalProfileID: current.RecipientID, PeerProfileID: current.RequesterID,
			RequestID: current.RequestID, RequestDigest: current.RequestDigest},
		HolderDeviceID: holderID, HolderDeviceKey: base64.RawURLEncoding.EncodeToString(holderDevice.Public().(ed25519.PublicKey)),
		RosterHead: holderRoster.head, IssuedAtMS: fixture.now.UnixMilli(), ExpiresAtMS: original.ExpiresAtMS}
	scopeJSON, _ := json.Marshal([]string{genesis.Scope.LocalProfileID, genesis.Scope.PeerProfileID,
		genesis.Scope.RequestID, genesis.Scope.RequestDigest})
	frame, err = relayFriendDecisionV7Frame("genesis", 0, string(scopeJSON), genesis.HolderDeviceID,
		genesis.HolderDeviceKey, genesis.RosterHead, strconv.FormatInt(genesis.IssuedAtMS, 10),
		strconv.FormatInt(genesis.ExpiresAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	genesis.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(holderDevice, frame))
	genesisRaw, _ := json.Marshal(genesis)
	pending := current
	pending.Epoch = 0
	pending.Phase = "PENDING"
	pending.HeadDigest = originalDigest
	current.HeadDigest, err = verifyFriendDecisionV7Genesis(genesisRaw, pending,
		storedRelayRoster{verifiedRelayRoster: holderRoster}, fixture.now.UnixMilli(), original.ExpiresAtMS)
	if err != nil {
		t.Fatal(err)
	}
	tx := fixture.tx(t)
	defer tx.Rollback()
	codeID := strings.Repeat("6", 64)
	if _, err = tx.ExecContext(ctx, `INSERT INTO relay_friend_codes
		(relay_id,generation_id,code_id,code_digest,recipient_id,issuer_grant_id,issued_at_ms,expires_at_ms,use_limit)
		VALUES(?,?,?,?,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID, codeID,
		bytesRepeated(0x71, 32), current.RecipientID, holderGrant, fixture.now.UnixMilli(),
		original.ExpiresAtMS, 1); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO relay_friend_code_uses
		(relay_id,generation_id,code_id,requester_id,request_id,ciphertext_digest,expires_at_ms)
		VALUES(?,?,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID, codeID,
		current.RequesterID, requestID, bytesRepeated(0x72, 32), original.ExpiresAtMS); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO relay_friend_request_reservations
		(relay_id,generation_id,requester_id,request_id,recipient_id,ciphertext_bytes)
		VALUES(?,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID,
		current.RequesterID, requestID, current.RecipientID, 64); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO relay_friend_request_addresses
		(relay_id,generation_id,requester_id,request_id,recipient_id,recipient_device_id,
		 requester_device_id,requester_grant_id,sender_signal_proof) VALUES(?,?,?,?,?,?,?,?,?)`,
		fixture.scope.RelayID, fixture.scope.GenerationID, current.RequesterID, requestID, current.RecipientID,
		holderID, requesterID, requesterGrant, "{}"); err != nil {
		t.Fatal(err)
	}
	if err = relaypolicy.InsertFriendDecisionPending(ctx, tx, fixture.scope, pending, string(originalRaw)); err != nil {
		t.Fatal(err)
	}
	if err = relaypolicy.ConfirmFriendDecisionGenesis(ctx, tx, fixture.scope, pending, current.HeadDigest); err != nil {
		t.Fatal(err)
	}
	encodedRoster, _ := json.Marshal(holderProof)
	if err = relaypolicy.StoreFriendDecisionRosterProof(ctx, tx, fixture.scope, current.RecipientID,
		holderRoster.head, string(encodedRoster)); err != nil {
		t.Fatal(err)
	}
	signal := make([]byte, 33)
	signal[0] = 5
	identity := relaySignalIdentityProof{Version: 1, ProfileID: current.RecipientID, DeviceID: holderID,
		RosterHead: holderRoster.head, SignalPublicKey: base64.RawURLEncoding.EncodeToString(signal)}
	frame, err = signatureFrame(relaySignalIdentityDomain, "1", identity.ProfileID, identity.DeviceID,
		identity.RosterHead, identity.SignalPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	identity.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(holderDevice, frame))
	if _, err = tx.ExecContext(ctx, `INSERT INTO relay_signal_identities
		(relay_id,generation_id,profile_id,device_id,roster_head,signal_public_key,signature)
		VALUES(?,?,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID, identity.ProfileID,
		identity.DeviceID, identity.RosterHead, identity.SignalPublicKey, identity.Signature); err != nil {
		t.Fatal(err)
	}
	nonce := strings.Repeat("5", 64)
	basis, until, err := readCurrentFriendDecisionV7LeaseBasis(ctx, tx, fixture.scope, current,
		originalRaw, genesisRaw, holderID, nonce, fixture.now)
	want, errCommit := friendDecisionV7GrantCommitment(holderGrant, holderID, nonce)
	if err != nil || errCommit != nil || basis.DeviceID != holderID || basis.SignalPublicKey != identity.SignalPublicKey ||
		basis.GrantCommitment != want || until <= fixture.now.UnixMilli() {
		t.Fatalf("current signed F7 lease basis = %+v, %d, %v, commitment %v", basis, until, err, errCommit)
	}
	wrong := current
	wrong.HeadDigest = strings.Repeat("f", 64)
	if _, _, err = readCurrentFriendDecisionV7LeaseBasis(ctx, tx, fixture.scope, wrong,
		originalRaw, genesisRaw, holderID, nonce, fixture.now); err == nil {
		t.Fatal("wrong decision head admitted")
	}
	successorID := publicKeyID(successorDevice.Public().(ed25519.PublicKey))
	transfer := relayFriendDecisionV7Transfer{Version: 2, OriginProtocol: 7, PredecessorProtocol: 7,
		Scope: genesis.Scope, FromEpoch: 1, ToEpoch: 2, FromDeviceID: holderID, ToDeviceID: successorID,
		ToDeviceKey: base64.RawURLEncoding.EncodeToString(successorDevice.Public().(ed25519.PublicKey)),
		RosterHead:  holderRoster.head, Predecessor: current.HeadDigest,
		IssuedAtMS: fixture.now.UnixMilli(), ExpiresAtMS: original.ExpiresAtMS}
	frame, err = relayFriendDecisionV7Frame("transfer", 7, string(scopeJSON), "1", "2",
		transfer.FromDeviceID, transfer.ToDeviceID, transfer.ToDeviceKey, transfer.RosterHead,
		transfer.Predecessor, strconv.FormatInt(transfer.IssuedAtMS, 10),
		strconv.FormatInt(transfer.ExpiresAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	transfer.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(holderDevice, frame))
	transferRaw, _ := json.Marshal(transfer)
	transferSum := sha256.Sum256(transferRaw)
	transferDigest := hex.EncodeToString(transferSum[:])
	ack := relayFriendDecisionV7RequesterAck{Version: 2, OriginProtocol: 7, PredecessorProtocol: 7,
		Kind: "handoff-ack", RequestID: requestID, RequestDigest: requestDigest,
		IntentDigest: transferDigest, FromEpoch: 1, ToEpoch: 2, FromDeviceID: holderID,
		ToDeviceID: successorID, Predecessor: current.HeadDigest, IssuedAtMS: fixture.now.UnixMilli()}
	frame, err = relayFriendDecisionV7AckFrame(7, ack.RequestID, ack.RequestDigest,
		ack.IntentDigest, "1", "2", ack.FromDeviceID, ack.ToDeviceID, ack.Predecessor,
		strconv.FormatInt(ack.IssuedAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	ack.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(requesterRoot, frame))
	ackRaw, _ := json.Marshal(ack)
	ackSum := sha256.Sum256(ackRaw)
	ackDigest := hex.EncodeToString(ackSum[:])
	confirm := relayFriendDecisionV7Confirmation{Version: 2, OriginProtocol: 7, PredecessorProtocol: 7,
		Scope: genesis.Scope, TransferDigest: transferDigest, RequesterAckDigest: ackDigest,
		DeviceID: successorID, IssuedAtMS: fixture.now.UnixMilli()}
	frame, err = relayFriendDecisionV7Frame("confirm", 7, string(scopeJSON), confirm.TransferDigest,
		confirm.RequesterAckDigest, confirm.DeviceID, strconv.FormatInt(confirm.IssuedAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	confirm.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(successorDevice, frame))
	confirmRaw, _ := json.Marshal(confirm)
	confirmSum := sha256.Sum256(confirmRaw)
	confirmDigest := hex.EncodeToString(confirmSum[:])
	edge := relaypolicy.FriendDecisionLineage{RequesterID: current.RequesterID, RequestID: requestID,
		RequestDigest: requestDigest, RecipientID: current.RecipientID, FromEpoch: 1, ToEpoch: 2,
		PredecessorHead: current.HeadDigest, SuccessorHead: confirmDigest, OriginProtocol: 7,
		PredecessorProtocol: 7, TransferDigest: transferDigest, RequesterAckDigest: ackDigest,
		ConfirmationDigest: confirmDigest, RosterHead: holderRoster.head, IntentJSON: string(transferRaw),
		RequesterAckJSON: string(ackRaw), ConfirmationJSON: string(confirmRaw)}
	edge.ProofDigest = edge.CanonicalProofDigest(fixture.scope)
	if err = relaypolicy.BeginFriendDecisionTransfer(ctx, tx, fixture.scope, current, transferDigest); err != nil {
		t.Fatal(err)
	}
	current.Phase, current.PendingDigest = "TRANSFERRING", transferDigest
	if err = relaypolicy.RecordFriendDecisionAck(ctx, tx, fixture.scope, current, ackDigest); err != nil {
		t.Fatal(err)
	}
	current.AckDigest = ackDigest
	if err = relaypolicy.InsertFriendDecisionLineage(ctx, tx, fixture.scope, edge); err != nil {
		t.Fatal(err)
	}
	if err = relaypolicy.ConfirmFriendDecisionTransfer(ctx, tx, fixture.scope, current, successorID, confirmDigest); err != nil {
		t.Fatal(err)
	}
	current.Phase, current.PendingDigest, current.AckDigest = "ACTIVE", "", ""
	current.Epoch, current.CurrentDeviceID, current.HeadDigest = 2, successorID, confirmDigest
	successorIdentity := identity
	successorIdentity.DeviceID = successorID
	frame, err = signatureFrame(relaySignalIdentityDomain, "1", successorIdentity.ProfileID,
		successorIdentity.DeviceID, successorIdentity.RosterHead, successorIdentity.SignalPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	successorIdentity.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(successorDevice, frame))
	if _, err = tx.ExecContext(ctx, `INSERT INTO relay_signal_identities
		(relay_id,generation_id,profile_id,device_id,roster_head,signal_public_key,signature)
		VALUES(?,?,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID,
		successorIdentity.ProfileID, successorIdentity.DeviceID, successorIdentity.RosterHead,
		successorIdentity.SignalPublicKey, successorIdentity.Signature); err != nil {
		t.Fatal(err)
	}
	if _, _, err = readCurrentFriendDecisionV7LeaseBasis(ctx, tx, fixture.scope, current,
		originalRaw, genesisRaw, holderID, nonce, fixture.now); err != nil {
		t.Fatal("complete confirmed transfer lost historical holder", err)
	}
	projection, err = authority.authorityDigest(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	currentHostHead := relayHostAuthorityHead{Revision: f7Head.Revision + 1,
		Operation: strings.Repeat("c", 64), Digest: projection}
	if _, err = tx.ExecContext(ctx, `UPDATE relay_server_authority SET revision=?,operation=?,digest=? WHERE id=1`,
		currentHostHead.Revision, currentHostHead.Operation, currentHostHead.Digest); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var databaseSeq int
	var databaseName, path string
	if err = authority.db.QueryRowContext(ctx, `PRAGMA database_list`).Scan(&databaseSeq, &databaseName, &path); err != nil {
		t.Fatal(err)
	}
	workerRequest := friendDecisionV7LeaseVerifyRequest{Scope: relayCommunityAuthorityScope{
		Project: protected.gate.project, ServerID: protected.runtime.serverID,
		CutoverDigest: protected.runtime.cutoverDigest, RelayID: fixture.scope.RelayID,
		GenerationID: fixture.scope.GenerationID}, Head: currentHostHead,
		RequesterID: current.RequesterID, RequestID: current.RequestID,
		FriendRequestDigest: current.RequestDigest, Genesis: genesisRaw,
		HolderDeviceID: holderID, ClientNonce: nonce, Nonce: strings.Repeat("7", 64)}
	workerRaw, _ := json.Marshal(workerRequest)
	receipt, err := verifyFriendDecisionV7LeaseSnapshot(ctx, path, workerRaw, func() time.Time { return fixture.now })
	if err != nil || receipt.Head != currentHostHead || receipt.Decision.Epoch != 2 || receipt.AudienceCount != 2 ||
		receipt.Holder.DeviceID != holderID || receipt.Holder.GrantCommitment != want ||
		receipt.ExpiresAtMS <= fixture.now.UnixMilli() {
		t.Fatalf("positive pinned F7 worker = %+v, %v", receipt, err)
	}
	workerRequest.Head = f7Head
	workerRaw, _ = json.Marshal(workerRequest)
	if _, err = verifyFriendDecisionV7LeaseSnapshot(ctx, path, workerRaw, func() time.Time { return fixture.now }); err == nil {
		t.Fatal("stale Host F7 authority head admitted")
	}
	read, err = authority.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	leaseHead, err := authority.planFriendDecisionV7LeaseMarkerMigration(ctx, read,
		currentHostHead, strings.Repeat("d", 64))
	_ = read.Rollback()
	if err != nil {
		t.Fatal(err)
	}
	migrationRoom := t.TempDir()
	if _, err = authority.db.ExecContext(ctx, `VACUUM INTO ?`, filepath.Join(migrationRoom, membershipDatabaseFile)); err != nil {
		t.Fatal(err)
	}
	var migrationKey [32]byte
	copy(migrationKey[:], bytesRepeated(0x76, 32))
	migrationFrame := relayPreacceptPlanFrame{Version: 1,
		Binding: protected.gate.runtime.hostBinding(protected.gate.project), Head: currentHostHead,
		Operation: strings.Repeat("d", 64), Nonce: strings.Repeat("8", 64),
		Key: hex.EncodeToString(migrationKey[:])}
	mac, err := relayHostMAC(migrationKey, append([]string{relayF7LeaseMarkerPlanRequestDomain},
		relayPreacceptPlanFields(migrationFrame)...)...)
	if err != nil {
		t.Fatal(err)
	}
	migrationFrame.MAC = hex.EncodeToString(mac)
	migrationRaw, _ := json.Marshal(migrationFrame)
	var migrationOut bytes.Buffer
	if err = runRelayMigrationPlanWorker(ctx, migrationRoom,
		bytes.NewReader(append(migrationRaw, '\n')), &migrationOut, 8); err != nil {
		t.Fatal("stopped protocol-8 plan worker", err)
	}
	var migrationResponse relayPreacceptPlanFrame
	if json.Unmarshal(bytes.TrimSpace(migrationOut.Bytes()), &migrationResponse) != nil ||
		migrationResponse.Successor == nil || *migrationResponse.Successor != leaseHead {
		t.Fatalf("stopped F7 marker plan differs from local plan: %s", migrationOut.Bytes())
	}
	migrationFrame.Successor = &leaseHead
	mac, err = relayHostMAC(migrationKey, append([]string{relayF7LeaseMarkerCommitRequestDomain},
		relayPreacceptCommitFields(migrationFrame)...)...)
	if err != nil {
		t.Fatal(err)
	}
	migrationFrame.MAC = hex.EncodeToString(mac)
	migrationRaw, _ = json.Marshal(migrationFrame)
	migrationOut.Reset()
	if err = runRelayMigrationCommitWorker(ctx, migrationRoom,
		bytes.NewReader(append(migrationRaw, '\n')), &migrationOut, 8); err != nil {
		t.Fatal("stopped protocol-8 commit worker", err)
	}
	testRelayMigrationVerifyHead(t, migrationRoom, relayPreacceptPlanFrame{Version: 1,
		Binding: migrationFrame.Binding, Head: leaseHead, Operation: leaseHead.Operation,
		Nonce: migrationFrame.Nonce, Key: migrationFrame.Key}, 8, true)
	if err = authority.commitPreparedFriendDecisionV7LeaseMarkerMigration(ctx, currentHostHead, leaseHead); err != nil {
		t.Fatal(err)
	}
	if err = authority.commitPreparedFriendDecisionV7LeaseMarkerMigration(ctx, currentHostHead, leaseHead); err != nil {
		t.Fatal("exact stopped F7 marker migration replay rejected", err)
	}
	read, err = authority.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = authority.current(ctx, read); err == nil {
		t.Fatal("protocol 7 Server accepted protocol 8 marker schema")
	}
	_ = read.Rollback()
	authority.protocol = 8
	workerRequest.Head = leaseHead
	workerRaw, _ = json.Marshal(workerRequest)
	liveReceipt, err := verifyFriendDecisionV7LeaseSnapshot(ctx, path, workerRaw, func() time.Time { return fixture.now })
	if err != nil || liveReceipt.Head != leaseHead || liveReceipt.Holder != receipt.Holder ||
		liveReceipt.Decision != receipt.Decision || liveReceipt.AudienceCount != receipt.AudienceCount {
		t.Fatal("live protocol-8 holder basis changed", err)
	}
	workerRequest.Head = currentHostHead
	workerRaw, _ = json.Marshal(workerRequest)
	if _, err = verifyFriendDecisionV7LeaseSnapshot(ctx, path, workerRaw, func() time.Time { return fixture.now }); err == nil {
		t.Fatal("protocol-8 worker accepted the previous F7 head")
	}
	verifyRoom := t.TempDir()
	if _, err = authority.db.ExecContext(ctx, `VACUUM INTO ?`, filepath.Join(verifyRoom, membershipDatabaseFile)); err != nil {
		t.Fatal(err)
	}
	testRelayMigrationVerifyHead(t, verifyRoom, relayPreacceptPlanFrame{Version: 1,
		Binding: protected.gate.runtime.hostBinding(protected.gate.project), Head: leaseHead,
		Operation: leaseHead.Operation, Nonce: strings.Repeat("8", 64),
		Key: hex.EncodeToString(bytesRepeated(0x76, 32))}, 8, true)
	issuer := ed25519.NewKeyFromSeed(bytesRepeated(0x74, 32))
	bearer := base64.RawURLEncoding.EncodeToString(bytesRepeated(0x75, 32))
	bearerDigest, err := opaqueFriendBearerDigest(bearer)
	if err != nil {
		t.Fatal(err)
	}
	lease := relayFriendDecisionV7HolderLease{Schema: 1, Scope: workerRequest.Scope,
		Head: leaseHead, Lineage: relayFriendDecisionHostLineage{
			PredecessorHead: f6Head, TransitionHead: f7Head, ApprovalDigest: approved.DecisionDigest},
		Decision: receipt.Decision, Holder: receipt.Holder,
		Budget: relayFriendDecisionV7LeaseBudget{AudienceCount: 2, MaxCapabilitiesPerRequest: 7,
			MaxEventsPerCapability: 16, MaxEnvelopeBytes: 3072,
			MaxReservedBytes: 1048576, MaxCapabilityLifetimeMS: 900000},
		CapabilityDigest: hex.EncodeToString(bearerDigest[:]), ClientNonce: nonce,
		IssuedAtMS: fixture.now.UnixMilli(), ExpiresAtMS: fixture.now.Add(30 * time.Second).UnixMilli(),
		IssuerKeyID: publicKeyID(issuer.Public().(ed25519.PublicKey))}
	leaseFrame, err := lease.frame()
	if err != nil {
		t.Fatal(err)
	}
	lease.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(issuer, leaseFrame))
	opaqueLimits := relaypolicy.OpaqueFriendLimits{MaxCapabilities: 64, MaxCapabilitiesPerRequest: 3,
		MaxRetainedEvents: 256, MaxEventsPerCapability: 16, MaxEnvelopeBytes: 3072,
		MaxReservedBytes: 1048576, MaxLifetime: 15 * time.Minute}
	// Both historical holders must be recorded under the same pre-transition
	// Host head. A failed second write must leave neither capability behind.
	secondNonce := strings.Repeat("9", 64)
	secondBearer := base64.RawURLEncoding.EncodeToString(bytesRepeated(0x77, 32))
	secondDigest, err := opaqueFriendBearerDigest(secondBearer)
	if err != nil {
		t.Fatal(err)
	}
	lookupTx := fixture.tx(t)
	secondHolder, _, err := readCurrentFriendDecisionV7LeaseBasis(ctx, lookupTx, fixture.scope,
		current, originalRaw, genesisRaw, successorID, secondNonce, fixture.now)
	_ = lookupTx.Rollback()
	if err != nil {
		t.Fatal("successor holder basis", err)
	}
	secondLease := lease
	secondLease.Holder = secondHolder
	secondLease.CapabilityDigest = hex.EncodeToString(secondDigest[:])
	secondLease.ClientNonce = secondNonce
	secondFrame, err := secondLease.frame()
	if err != nil {
		t.Fatal(err)
	}
	secondLease.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(issuer, secondFrame))
	holderRequests := []relayFriendDecisionV7HolderRequest{
		{RecipientDeviceID: holderID, OpaqueBearer: bearer, ClientNonce: nonce},
		{RecipientDeviceID: successorID, OpaqueBearer: secondBearer, ClientNonce: secondNonce},
	}
	signedLeases := []relayFriendDecisionV7HolderLease{lease, secondLease}
	if holderRequests[0].RecipientDeviceID > holderRequests[1].RecipientDeviceID {
		holderRequests[0], holderRequests[1] = holderRequests[1], holderRequests[0]
		signedLeases[0], signedLeases[1] = signedLeases[1], signedLeases[0]
	}
	batchValid := func(candidate []relayFriendDecisionV7HolderLease) bool {
		return validFriendDecisionV7LeaseBatch(candidate, holderRequests, leaseHead,
			workerRequest.Scope, current.RequesterID, requestID, requestDigest,
			issuer.Public().(ed25519.PublicKey), fixture.now.UnixMilli())
	}
	if !batchValid(signedLeases) || batchValid(signedLeases[:1]) {
		t.Fatal("complete signed holder set accepted incompletely")
	}
	if validFriendDecisionV7LeaseBatch(signedLeases, holderRequests, leaseHead,
		workerRequest.Scope, current.RequesterID, requestID, requestDigest,
		issuer.Public().(ed25519.PublicKey), lease.ExpiresAtMS) {
		t.Fatal("expired second-holder batch admitted")
	}
	mixedHead := append([]relayFriendDecisionV7HolderLease(nil), signedLeases...)
	mixedHead[1].Head = currentHostHead
	if batchValid(mixedHead) {
		t.Fatal("mixed Host heads admitted as one holder set")
	}
	failedTx := fixture.tx(t)
	if err = recordFriendDecisionV7HolderCapability(ctx, failedTx, authority, workerRequest.Scope,
		lease, issuer.Public().(ed25519.PublicKey), genesisRaw, requesterID, requesterGrant,
		bearer, fixture.now.Add(30*time.Second), fixture.now, opaqueLimits); err != nil {
		t.Fatal("first holder before failed batch", err)
	}
	badSecond := secondLease
	badSecond.Holder.GrantCommitment = strings.Repeat("f", 64)
	if err = recordFriendDecisionV7HolderCapabilityInBatch(ctx, failedTx, authority,
		workerRequest.Scope, badSecond, issuer.Public().(ed25519.PublicKey), genesisRaw,
		requesterID, requesterGrant, secondBearer, fixture.now.Add(30*time.Second),
		fixture.now, opaqueLimits, true); err == nil {
		t.Fatal("invalid second holder admitted after first insert")
	}
	if err = failedTx.Rollback(); err != nil {
		t.Fatal("failed holder batch rollback", err)
	}
	batchTx := fixture.tx(t)
	if err = recordFriendDecisionV7HolderCapability(ctx, batchTx, authority, workerRequest.Scope,
		lease, issuer.Public().(ed25519.PublicKey), genesisRaw, requesterID, requesterGrant,
		bearer, fixture.now.Add(30*time.Second), fixture.now, opaqueLimits); err != nil {
		t.Fatal("first holder of atomic batch", err)
	}
	replayHead := relayHostAuthorityHead{Revision: leaseHead.Revision + 1,
		Operation: strings.Repeat("a", 64), Digest: strings.Repeat("b", 64)}
	replay := func(head relayHostAuthorityHead, requests []relayFriendDecisionV7HolderRequest) (relayFriendDecisionV7BatchIssue, bool, error) {
		return readCommittedFriendDecisionV7HolderBatch(ctx, batchTx, workerRequest.Scope, head,
			requests, genesisRaw, current.RequesterID, requestID, requestDigest,
			issuer.Public().(ed25519.PublicKey), fixture.now.Add(30*time.Second), fixture.now)
	}
	if _, present, err := replay(replayHead, holderRequests); err == nil || present {
		t.Fatal("partial marker set replayed", err)
	}
	if err = recordFriendDecisionV7HolderCapabilityInBatch(ctx, batchTx, authority, workerRequest.Scope,
		secondLease, issuer.Public().(ed25519.PublicKey), genesisRaw, requesterID, requesterGrant,
		secondBearer, fixture.now.Add(30*time.Second), fixture.now, opaqueLimits, true); err != nil {
		t.Fatal("second holder of atomic batch", err)
	}
	if restored, present, err := replay(replayHead, holderRequests); err != nil || !present ||
		len(restored.Leases) != 2 || restored.CommittedHead != replayHead ||
		restored.Leases[0] != signedLeases[0] || restored.Leases[1] != signedLeases[1] {
		t.Fatal("exact committed holder set not replayed", err)
	}
	wrongReplay := replayHead
	wrongReplay.Revision++
	if _, present, err := replay(wrongReplay, holderRequests); err == nil || present {
		t.Fatal("stale Host head replayed", err)
	}
	var batchCount int
	if err = batchTx.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_friend_opaque_capabilities
		WHERE relay_id=? AND generation_id=? AND request_id=?`, fixture.scope.RelayID,
		fixture.scope.GenerationID, requestID).Scan(&batchCount); err != nil || batchCount != 2 {
		t.Fatalf("atomic holder count = %d, %v", batchCount, err)
	}
	_ = batchTx.Rollback()
	rolledBack := fixture.tx(t)
	if err = rolledBack.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_friend_opaque_capabilities
		WHERE relay_id=? AND generation_id=? AND request_id=?`, fixture.scope.RelayID,
		fixture.scope.GenerationID, requestID).Scan(&batchCount); err != nil || batchCount != 0 {
		t.Fatalf("rolled-back holder count = %d, %v", batchCount, err)
	}
	_ = rolledBack.Rollback()
	recordTx := fixture.tx(t)
	defer recordTx.Rollback()
	record := func(candidate relayFriendDecisionV7HolderLease, limits relaypolicy.OpaqueFriendLimits) error {
		return recordFriendDecisionV7HolderCapability(ctx, recordTx, authority, workerRequest.Scope,
			candidate, issuer.Public().(ed25519.PublicKey), genesisRaw, requesterID, requesterGrant,
			bearer, fixture.now.Add(30*time.Second), fixture.now, limits)
	}
	if err = recordFriendDecisionV7HolderCapability(nil, recordTx, authority, workerRequest.Scope,
		lease, issuer.Public().(ed25519.PublicKey), genesisRaw, requesterID, requesterGrant,
		bearer, fixture.now.Add(30*time.Second), fixture.now, opaqueLimits); err == nil {
		t.Fatal("nil context admitted F7 capability")
	}
	wrongLease := lease
	wrongLease.Head = f7Head
	if err = record(wrongLease, opaqueLimits); err == nil {
		t.Fatal("stale signed Host head admitted F7 capability")
	}
	wrongLease = lease
	wrongLease.Holder.GrantCommitment = strings.Repeat("f", 64)
	if err = record(wrongLease, opaqueLimits); err == nil {
		t.Fatal("altered holder grant commitment admitted F7 capability")
	}
	underprovisioned := opaqueLimits
	underprovisioned.MaxCapabilities = 6
	if err = record(lease, underprovisioned); err == nil {
		t.Fatal("Host budget shortfall admitted F7 capability")
	}
	if err = record(lease, opaqueLimits); err != nil {
		t.Fatal("signed current F7 capability rejected", err)
	}
	var recorded int
	if err = recordTx.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_friend_opaque_capabilities
		WHERE relay_id=? AND generation_id=? AND request_id=? AND recipient_device_id=?`,
		fixture.scope.RelayID, fixture.scope.GenerationID, requestID, holderID).Scan(&recorded); err != nil || recorded != 1 {
		t.Fatalf("durable exact holder capability count = %d, %v", recorded, err)
	}
	if err = recordTx.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_friend_decision_v7_lease_markers
		WHERE relay_id=? AND generation_id=? AND secret_digest=?`,
		fixture.scope.RelayID, fixture.scope.GenerationID, bearerDigest[:]).Scan(&recorded); err != nil || recorded != 1 {
		t.Fatalf("durable F7 marker count = %d, %v", recorded, err)
	}
	marked, err := relaypolicy.FriendDecisionV7LeaseMarkerPresent(ctx, recordTx,
		fixture.scope, bearerDigest)
	if err != nil || !marked {
		t.Fatalf("issued F7 bearer lacks mandatory marker: %v", err)
	}
	if err = genericOpaqueFriendBearerAllowed(ctx, recordTx, fixture.scope, 8, bearer); err == nil {
		t.Fatal("generic protocol-8 submit accepted marked F7 bearer")
	}
	if err = genericOpaqueFriendBearerAllowed(ctx, recordTx, fixture.scope, 6, bearer); err != nil {
		t.Fatal("legacy protocol-6 generic bearer behavior changed", err)
	}
	if _, err = authority.current(ctx, recordTx); err == nil {
		t.Fatal("uncommitted F7 capability/marker was accepted under old Host head")
	}
	projection, err = authority.authorityDigest(ctx, recordTx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = recordTx.ExecContext(ctx, `UPDATE relay_server_authority SET revision=?,operation=?,digest=? WHERE id=1`,
		leaseHead.Revision+1, strings.Repeat("e", 64), projection); err != nil {
		t.Fatal(err)
	}
	if _, err = authority.current(ctx, recordTx); err != nil {
		t.Fatal("new F7 capability/marker projection not covered by Host head", err)
	}
	markedSession := relayResolvedSession{Claim: relaySessionClaim{ProfileID: current.RequesterID,
		DeviceID: requesterID, RosterHead: requesterRoster.head}, GrantID: requesterGrant}
	markedEvent := relayOpaqueFriendSubmission{RecipientID: current.RecipientID,
		RecipientDeviceID: holderID, RequestID: current.RequestID,
		Capability: bearer, EventID: strings.Repeat("9", 64),
		ExpiresAt: fixture.now.Add(20 * time.Second), Ciphertext: []byte("opaque")}
	bounded, err := currentFriendDecisionV7MarkedSendLimits(ctx, recordTx, authority,
		workerRequest.Scope, issuer.Public().(ed25519.PublicKey), markedSession,
		markedEvent, fixture.now, opaqueLimits)
	if err != nil || bounded.MaxCapabilitiesPerRequest != 7 {
		t.Fatalf("current marked F7 send denied: %+v, %v", bounded, err)
	}
	wrongEvent := markedEvent
	wrongEvent.RecipientDeviceID = strings.Repeat("f", 64)
	if _, err = currentFriendDecisionV7MarkedSendLimits(ctx, recordTx, authority,
		workerRequest.Scope, issuer.Public().(ed25519.PublicKey), markedSession,
		wrongEvent, fixture.now, opaqueLimits); err == nil {
		t.Fatal("marked F7 bearer allowed for another holder")
	}
	wrongSession := markedSession
	wrongSession.GrantID = strings.Repeat("f", 64)
	if _, err = currentFriendDecisionV7MarkedSendLimits(ctx, recordTx, authority,
		workerRequest.Scope, issuer.Public().(ed25519.PublicKey), wrongSession,
		markedEvent, fixture.now, opaqueLimits); err == nil {
		t.Fatal("marked F7 bearer allowed for another requester grant")
	}
	if _, err = recordTx.ExecContext(ctx, `UPDATE relay_friend_decision_v7_lease_markers
		SET lease_json='{}' WHERE relay_id=? AND generation_id=? AND secret_digest=?`,
		fixture.scope.RelayID, fixture.scope.GenerationID, bearerDigest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err = authority.current(ctx, recordTx); err == nil {
		t.Fatal("tampered F7 lease marker retained Host authority")
	}
	if err = recordTx.Rollback(); err != nil {
		t.Fatal(err)
	}
	tx = fixture.tx(t)
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SAVEPOINT stale_grant`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `UPDATE relay_admission_grants SET revoked_at_ms=? WHERE grant_id=?`,
		fixture.now.UnixMilli(), holderGrant); err != nil {
		t.Fatal(err)
	}
	if _, _, err = readCurrentFriendDecisionV7LeaseBasis(ctx, tx, fixture.scope, current,
		originalRaw, genesisRaw, holderID, nonce, fixture.now); err == nil {
		t.Fatal("revoked historical holder grant admitted")
	}
	if _, err = tx.ExecContext(ctx, `ROLLBACK TO stale_grant`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `RELEASE stale_grant`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `SAVEPOINT stale_roster`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `UPDATE relay_session_rosters SET quarantined=1 WHERE relay_id=?
		AND generation_id=? AND profile_id=?`, fixture.scope.RelayID, fixture.scope.GenerationID,
		current.RecipientID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = readCurrentFriendDecisionV7LeaseBasis(ctx, tx, fixture.scope, current,
		originalRaw, genesisRaw, holderID, nonce, fixture.now); err == nil {
		t.Fatal("quarantined current holder roster admitted")
	}
	if _, err = tx.ExecContext(ctx, `ROLLBACK TO stale_roster`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `RELEASE stale_roster`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM relay_friend_decision_lineage WHERE relay_id=? AND generation_id=?
		AND requester_id=? AND request_id=? AND from_epoch=1`, fixture.scope.RelayID, fixture.scope.GenerationID,
		current.RequesterID, current.RequestID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = readCurrentFriendDecisionV7LeaseBasis(ctx, tx, fixture.scope, current,
		originalRaw, genesisRaw, holderID, nonce, fixture.now); err == nil {
		t.Fatal("missing signed transfer edge admitted historical lease")
	}
	if _, _, err = readCurrentFriendDecisionV7LeaseBasis(ctx, tx, fixture.scope, current,
		originalRaw, genesisRaw, holderID, nonce, fixture.now.Add(2*time.Hour)); err == nil {
		t.Fatal("stale grant admitted")
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	// This is an actual protocol-8 SQLite successor, not a synthetic head:
	// plan the exact two-marker write and then commit the same protected change.
	mutateBatch := func(ctx context.Context, write *sql.Tx) error {
		if err := recordFriendDecisionV7HolderCapability(ctx, write, authority, workerRequest.Scope,
			lease, issuer.Public().(ed25519.PublicKey), genesisRaw, requesterID, requesterGrant,
			bearer, fixture.now.Add(30*time.Second), fixture.now, opaqueLimits); err != nil {
			return err
		}
		return recordFriendDecisionV7HolderCapabilityInBatch(ctx, write, authority, workerRequest.Scope,
			secondLease, issuer.Public().(ed25519.PublicKey), genesisRaw, requesterID, requesterGrant,
			secondBearer, fixture.now.Add(30*time.Second), fixture.now, opaqueLimits, true)
	}
	successor, err := authority.plan(ctx, leaseHead, strings.Repeat("a", 64), mutateBatch)
	if err != nil {
		t.Fatal("plan exact marker batch", err)
	}
	if err = authority.commitPrepared(ctx, leaseHead, successor, mutateBatch); err != nil {
		t.Fatal("commit exact marker batch", err)
	}
	batchInput := relayFriendDecisionV7BatchReadRequest{Scope: workerRequest.Scope,
		RequesterID: current.RequesterID, RequestID: requestID, RequestDigest: requestDigest,
		GenesisRaw: string(genesisRaw), ExpectedSuccessor: successor,
		IssuerPublicKey:    base64.RawURLEncoding.EncodeToString(issuer.Public().(ed25519.PublicKey)),
		RequestClientNonce: strings.Repeat("c", 64), WorkerNonce: strings.Repeat("d", 64),
		ExpiresAtMS: fixture.now.Add(30 * time.Second).UnixMilli()}
	for _, entry := range holderRequests {
		capDigest, digestErr := opaqueFriendBearerDigest(entry.OpaqueBearer)
		if digestErr != nil {
			t.Fatal(digestErr)
		}
		batchInput.Holders = append(batchInput.Holders, relayFriendDecisionV7BatchReadHolder{
			RecipientDeviceID: entry.RecipientDeviceID, CapabilityDigest: hex.EncodeToString(capDigest[:]),
			ClientNonce: entry.ClientNonce})
	}
	inputRaw, _ := json.Marshal(batchInput)
	confirmed, verifyErr := verifyFriendDecisionV7CommittedBatchSnapshot(ctx, path, inputRaw,
		func() time.Time { return fixture.now })
	if verifyErr != nil || !confirmed.Verified || confirmed.Successor != successor ||
		confirmed.AudienceCount != 2 || !validHexID(confirmed.MarkerDigest, 64) {
		t.Fatal("read-only exact batch verification", verifyErr)
	}
	canonicalLeases := make([]string, 0, len(signedLeases))
	for _, signed := range signedLeases {
		leaseRaw, marshalErr := json.Marshal(signed)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		canonicalLeases = append(canonicalLeases, string(leaseRaw))
	}
	canonicalSet, _ := json.Marshal(canonicalLeases)
	expectedMarkerDigest := sha256.Sum256(canonicalSet)
	if confirmed.MarkerDigest != hex.EncodeToString(expectedMarkerDigest[:]) {
		t.Fatal("ordered signed marker digest changed")
	}
	if output := os.Getenv("PAWTALK_DM10_BATCH_INTEROP_OUTPUT"); output != "" {
		// QA only: all bearer bytes and signing keys stay outside this public
		// fixture. The Node checker reconstructs its fixed synthetic bearers.
		fixtureBytes, marshalErr := json.Marshal(struct {
			Scope         relayCommunityAuthorityScope       `json:"scope"`
			OriginalHead  relayHostAuthorityHead             `json:"originalHead"`
			CommittedHead relayHostAuthorityHead             `json:"committedHead"`
			RequesterID   string                             `json:"requesterId"`
			RecipientID   string                             `json:"recipientId"`
			RequestID     string                             `json:"requestId"`
			RequestDigest string                             `json:"requestDigest"`
			MarkerDigest  string                             `json:"markerDigest"`
			Leases        []relayFriendDecisionV7HolderLease `json:"leases"`
		}{workerRequest.Scope, leaseHead, successor, current.RequesterID, current.RecipientID,
			requestID, requestDigest, confirmed.MarkerDigest, signedLeases})
		if marshalErr != nil {
			t.Fatal("cannot write public DM10 interop fixture", marshalErr)
		}
		file, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal("cannot create new DM10 interop fixture", err)
		}
		_, writeErr := file.Write(fixtureBytes)
		if closeErr := file.Close(); writeErr != nil || closeErr != nil {
			t.Fatal("cannot save public DM10 interop fixture", writeErr, closeErr)
		}
	}
	publicReceipt, _ := json.Marshal(confirmed)
	if bytes.Contains(publicReceipt, []byte(bearer)) || bytes.Contains(publicReceipt, []byte(secondBearer)) {
		t.Fatal("raw bearer leaked from read-only worker")
	}
	partial := batchInput
	partial.Holders = partial.Holders[:1]
	partialRaw, _ := json.Marshal(partial)
	if _, verifyErr = verifyFriendDecisionV7CommittedBatchSnapshot(ctx, path, partialRaw,
		func() time.Time { return fixture.now }); verifyErr == nil {
		t.Fatal("partial batch verified")
	}
	wrongBatch := batchInput
	wrongBatch.ExpectedSuccessor = leaseHead
	wrongRaw, _ := json.Marshal(wrongBatch)
	if _, verifyErr = verifyFriendDecisionV7CommittedBatchSnapshot(ctx, path, wrongRaw,
		func() time.Time { return fixture.now }); verifyErr == nil {
		t.Fatal("stale Host successor verified")
	}
	if _, verifyErr = verifyFriendDecisionV7CommittedBatchSnapshot(ctx, path, inputRaw,
		func() time.Time { return fixture.now.Add(31 * time.Second) }); verifyErr == nil {
		t.Fatal("expired committed batch verified")
	}
	for label, change := range map[string]func(*relayFriendDecisionV7BatchReadRequest){
		"wrong holder digest": func(value *relayFriendDecisionV7BatchReadRequest) {
			value.Holders[0].CapabilityDigest = strings.Repeat("f", 64)
		},
		"wrong holder nonce": func(value *relayFriendDecisionV7BatchReadRequest) {
			value.Holders[0].ClientNonce = strings.Repeat("e", 64)
		},
		"wrong issuer key": func(value *relayFriendDecisionV7BatchReadRequest) {
			value.IssuerPublicKey = base64.RawURLEncoding.EncodeToString(bytesRepeated(0x55, 32))
		},
		"wrong genesis bytes": func(value *relayFriendDecisionV7BatchReadRequest) {
			value.GenesisRaw = " " + value.GenesisRaw
		},
		"mixed order": func(value *relayFriendDecisionV7BatchReadRequest) {
			value.Holders[0], value.Holders[1] = value.Holders[1], value.Holders[0]
		},
	} {
		candidate := batchInput
		candidate.Holders = append([]relayFriendDecisionV7BatchReadHolder(nil), batchInput.Holders...)
		change(&candidate)
		candidateRaw, _ := json.Marshal(candidate)
		if _, verifyErr = verifyFriendDecisionV7CommittedBatchSnapshot(ctx, path, candidateRaw,
			func() time.Time { return fixture.now }); verifyErr == nil {
			t.Fatal(label, "verified")
		}
	}
}
