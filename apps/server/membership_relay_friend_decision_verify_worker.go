package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

var errFriendDecisionVerifyWorker = errors.New("friend decision snapshot unavailable")

// The Host supplies its independently durable authority head. No decision row
// or digest supplied by the live Server is trusted by this installed worker.
type friendDecisionVerifyRequest struct {
	Scope               relayCommunityAuthorityScope `json:"scope"`
	Head                relayHostAuthorityHead       `json:"head"`
	RequesterID         string                       `json:"requesterId"`
	RequestID           string                       `json:"requestId"`
	FriendRequestDigest string                       `json:"friendRequestDigest"`
	ClientNonce         string                       `json:"clientNonce"`
	Nonce               string                       `json:"nonce"`
}

type friendDecisionVerifyHead struct {
	RequesterID         string `json:"requesterId"`
	RequestID           string `json:"requestId"`
	FriendRequestDigest string `json:"friendRequestDigest"`
	RecipientID         string `json:"recipientId"`
	CurrentDeviceID     string `json:"currentDeviceId"`
	Epoch               int    `json:"epoch"`
	HeadDigest          string `json:"headDigest"`
	Phase               string `json:"phase"`
	PendingDigest       string `json:"pendingDigest"`
	AckDigest           string `json:"ackDigest"`
	ClosedAtMS          int64  `json:"closedAtMs"`
}

type friendDecisionVerifyReceipt struct {
	Schema      int                      `json:"schema"`
	Nonce       string                   `json:"nonce"`
	ClientNonce string                   `json:"clientNonce"`
	Head        relayHostAuthorityHead   `json:"head"`
	Decision    friendDecisionVerifyHead `json:"decision"`
}

func validFriendDecisionSnapshot(head relaypolicy.FriendDecisionHead) bool {
	if head.Epoch < 0 || head.Epoch > 17 || head.ClosedAtMS < 0 {
		return false
	}
	switch head.Phase {
	case "PENDING":
		return head.Epoch == 0 && head.PendingDigest == "" && head.AckDigest == "" && head.ClosedAtMS == 0
	case "ACTIVE":
		return head.Epoch > 0 && head.PendingDigest == "" && head.AckDigest == "" && head.ClosedAtMS == 0
	case "TRANSFERRING":
		return head.Epoch > 0 && validHexID(head.PendingDigest, 64) &&
			(head.AckDigest == "" || validHexID(head.AckDigest, 64)) && head.ClosedAtMS == 0
	case "CLOSED":
		return head.Epoch > 0 && head.PendingDigest == "" && head.AckDigest == "" && head.ClosedAtMS > 0
	default:
		return false
	}
}

func verifyFriendDecisionSnapshot(ctx context.Context, path string, raw []byte) (friendDecisionVerifyReceipt, error) {
	return verifyFriendDecisionSnapshotProtocol(ctx, path, raw, 5)
}

func verifyFriendDecisionSnapshotProtocol(ctx context.Context, path string, raw []byte, protocol int) (friendDecisionVerifyReceipt, error) {
	var denied friendDecisionVerifyReceipt
	if (protocol != 5 && protocol != 6 && protocol != 7 && protocol != 8) || ctx.Err() != nil || len(raw) == 0 || len(raw) > 2048 || path == "" {
		return denied, errFriendDecisionVerifyWorker
	}
	object, err := decodeRelayDenyPolicyObject(raw, "scope", "head", "requesterId", "requestId", "friendRequestDigest", "clientNonce", "nonce")
	if err != nil {
		return denied, errFriendDecisionVerifyWorker
	}
	if _, err = decodeRelayDenyPolicyObject(object["scope"], "project", "serverId", "cutoverDigest", "relayId", "generationId"); err != nil {
		return denied, errFriendDecisionVerifyWorker
	}
	if _, err = decodeRelayDenyPolicyObject(object["head"], "revision", "operation", "digest"); err != nil {
		return denied, errFriendDecisionVerifyWorker
	}
	var request friendDecisionVerifyRequest
	if json.Unmarshal(raw, &request) != nil || !request.Scope.valid() || !request.Head.valid() ||
		!validHexID(request.RequesterID, 64) || !validHexID(request.RequestID, 64) ||
		!validHexID(request.FriendRequestDigest, 64) || !validHexID(request.ClientNonce, 64) ||
		!validHexID(request.Nonce, 64) {
		return denied, errFriendDecisionVerifyWorker
	}
	db, err := openMembershipReadOnly(path)
	if err != nil {
		return denied, errFriendDecisionVerifyWorker
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return denied, errFriendDecisionVerifyWorker
	}
	defer tx.Rollback()
	if verifyCommunityDisclosureScopeSnapshot(ctx, tx, request.Scope) != nil {
		return denied, errFriendDecisionVerifyWorker
	}
	scope := relaypolicy.FriendCodeScope{RelayID: request.Scope.RelayID, GenerationID: request.Scope.GenerationID}
	authority := relayAuthorityDatabase{db: db, scope: scope, maxRows: relayStartupMaxAuthorityRows, protocol: protocol}
	observed, err := authority.current(ctx, tx)
	if err != nil || observed != request.Head {
		return denied, errFriendDecisionVerifyWorker
	}
	decision, _, err := relaypolicy.ReadFriendDecisionCommitment(ctx, tx, scope, request.RequesterID, request.RequestID)
	if err != nil || decision.RequestDigest != request.FriendRequestDigest || !validFriendDecisionSnapshot(decision) ||
		tx.Commit() != nil || ctx.Err() != nil {
		return denied, errFriendDecisionVerifyWorker
	}
	return friendDecisionVerifyReceipt{Schema: protocol - 4, Nonce: request.Nonce, ClientNonce: request.ClientNonce,
		Head: observed, Decision: friendDecisionVerifyHead{RequesterID: decision.RequesterID, RequestID: decision.RequestID,
			FriendRequestDigest: decision.RequestDigest, RecipientID: decision.RecipientID,
			CurrentDeviceID: decision.CurrentDeviceID, Epoch: decision.Epoch, HeadDigest: decision.HeadDigest,
			Phase: decision.Phase, PendingDigest: decision.PendingDigest, AckDigest: decision.AckDigest,
			ClosedAtMS: decision.ClosedAtMS}}, nil
}

func runFriendDecisionVerifyWorker() error {
	return runFriendDecisionVerifyWorkerProtocol(5)
}

func runFriendDecisionVerifyWorkerProtocol(protocol int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 2049))
	if err != nil || len(raw) > 2048 {
		return errFriendDecisionVerifyWorker
	}
	receipt, err := verifyFriendDecisionSnapshotProtocol(ctx, filepath.Join(stateDir(), membershipDatabaseFile), bytes.TrimSpace(raw), protocol)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(receipt)
}
