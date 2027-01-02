package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// Host provides its independently pinned authority head. The Client provides
// original signed genesis bytes because SQLite only retains their digest.
// The worker recomputes the complete signed audience and current holder basis
// from the read-only database. It cannot issue a capability or sign a lease.
type friendDecisionV7LeaseVerifyRequest struct {
	Scope               relayCommunityAuthorityScope `json:"scope"`
	Head                relayHostAuthorityHead       `json:"head"`
	RequesterID         string                       `json:"requesterId"`
	RequestID           string                       `json:"requestId"`
	FriendRequestDigest string                       `json:"friendRequestDigest"`
	Genesis             json.RawMessage              `json:"genesis"`
	HolderDeviceID      string                       `json:"holderDeviceId"`
	ClientNonce         string                       `json:"clientNonce"`
	Nonce               string                       `json:"nonce"`
}

type friendDecisionV7LeaseVerifyReceipt struct {
	Schema        int                              `json:"schema"`
	Nonce         string                           `json:"nonce"`
	ClientNonce   string                           `json:"clientNonce"`
	Head          relayHostAuthorityHead           `json:"head"`
	Decision      friendDecisionVerifyHead         `json:"decision"`
	Holder        relayFriendDecisionV7LeaseHolder `json:"holder"`
	AudienceCount int                              `json:"audienceCount"`
	ExpiresAtMS   int64                            `json:"expiresAtMs"`
}

func verifyFriendDecisionV7LeaseSnapshot(ctx context.Context, path string, raw []byte,
	clock func() time.Time) (friendDecisionV7LeaseVerifyReceipt, error) {
	var denied friendDecisionV7LeaseVerifyReceipt
	if ctx.Err() != nil || len(raw) == 0 || len(raw) > 4096 || path == "" || clock == nil {
		return denied, errFriendDecisionVerifyWorker
	}
	object, err := decodeRelayDenyPolicyObject(raw, "scope", "head", "requesterId", "requestId",
		"friendRequestDigest", "genesis", "holderDeviceId", "clientNonce", "nonce")
	if err != nil {
		return denied, errFriendDecisionVerifyWorker
	}
	if _, err = decodeRelayDenyPolicyObject(object["scope"], "project", "serverId", "cutoverDigest", "relayId", "generationId"); err != nil {
		return denied, errFriendDecisionVerifyWorker
	}
	if _, err = decodeRelayDenyPolicyObject(object["head"], "revision", "operation", "digest"); err != nil {
		return denied, errFriendDecisionVerifyWorker
	}
	var request friendDecisionV7LeaseVerifyRequest
	if json.Unmarshal(raw, &request) != nil || !request.Scope.valid() || !request.Head.valid() ||
		!validHexID(request.RequesterID, 64) || !validHexID(request.RequestID, 64) ||
		!validHexID(request.FriendRequestDigest, 64) || !validHexID(request.HolderDeviceID, 64) ||
		!validHexID(request.ClientNonce, 64) || !validHexID(request.Nonce, 64) ||
		len(request.Genesis) < 2 || len(request.Genesis) > 2048 {
		return denied, errFriendDecisionVerifyWorker
	}
	genesis, err := decodeRelayDenyPolicyObject(request.Genesis, "version", "originProtocol", "scope",
		"holderDeviceId", "holderDeviceKey", "rosterHead", "issuedAtMs", "expiresAtMs", "signature")
	if err != nil {
		return denied, errFriendDecisionVerifyWorker
	}
	if _, err := decodeRelayDenyPolicyObject(genesis["scope"], "localProfileId", "peerProfileId",
		"requestId", "requestDigest"); err != nil {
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
	scope := relaypolicy.FriendCodeScope{RelayID: request.Scope.RelayID,
		GenerationID: request.Scope.GenerationID}
	// The same read-only worker verifies the stopped F7 basis and its live
	// F8 successor. The full authority projection still checks the exact
	// schema, marker table and independently supplied Host head together.
	markers, err := relayStrictRouteTablePresent(ctx, tx, relaypolicy.FriendDecisionV7LeaseMarkerTable)
	if err != nil {
		return denied, errFriendDecisionVerifyWorker
	}
	protocol := 7
	if markers {
		protocol = 8
	}
	authority := relayAuthorityDatabase{db: db, scope: scope,
		maxRows: relayStartupMaxAuthorityRows, protocol: protocol}
	observed, err := authority.current(ctx, tx)
	if err != nil || observed != request.Head {
		return denied, errFriendDecisionVerifyWorker
	}
	decision, original, err := relaypolicy.ReadFriendDecisionCommitment(ctx, tx, scope,
		request.RequesterID, request.RequestID)
	if err != nil || decision.RequestDigest != request.FriendRequestDigest ||
		!validFriendDecisionSnapshot(decision) || decision.Phase != "ACTIVE" {
		return denied, errFriendDecisionVerifyWorker
	}
	holder, until, err := readCurrentFriendDecisionV7LeaseBasis(ctx, tx, scope,
		decision, json.RawMessage(original), request.Genesis, request.HolderDeviceID,
		request.ClientNonce, clock())
	if err != nil {
		return denied, errFriendDecisionVerifyWorker
	}
	var signedOriginal relayFriendRequestCommitment
	if json.Unmarshal([]byte(original), &signedOriginal) != nil {
		return denied, errFriendDecisionVerifyWorker
	}
	holders, err := readVerifiedFriendDecisionV7Holders(ctx, tx, scope, decision, signedOriginal, request.Genesis)
	if err != nil || len(holders) < 1 || len(holders) > 17 || tx.Commit() != nil || ctx.Err() != nil {
		return denied, errFriendDecisionVerifyWorker
	}
	return friendDecisionV7LeaseVerifyReceipt{Schema: 1, Nonce: request.Nonce,
		ClientNonce: request.ClientNonce, Head: observed,
		Decision: friendDecisionVerifyHead{RequesterID: decision.RequesterID,
			RequestID: decision.RequestID, FriendRequestDigest: decision.RequestDigest,
			RecipientID: decision.RecipientID, CurrentDeviceID: decision.CurrentDeviceID,
			Epoch: decision.Epoch, HeadDigest: decision.HeadDigest, Phase: decision.Phase,
			PendingDigest: decision.PendingDigest, AckDigest: decision.AckDigest,
			ClosedAtMS: decision.ClosedAtMS}, Holder: holder, AudienceCount: len(holders), ExpiresAtMS: until}, nil
}

func runFriendDecisionV7LeaseVerifyWorker() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4097))
	if err != nil || len(raw) > 4096 {
		return errFriendDecisionVerifyWorker
	}
	receipt, err := verifyFriendDecisionV7LeaseSnapshot(ctx,
		filepath.Join(stateDir(), membershipDatabaseFile), bytes.TrimSpace(raw), time.Now)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(receipt)
}
