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
	"io"
	"os"
	"path/filepath"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// Private Host read. Only digests cross this boundary; the original bearer
// remains in the Client and never appears in this request or response.
type relayFriendDecisionV7BatchReadHolder struct {
	RecipientDeviceID string `json:"recipientDeviceId"`
	CapabilityDigest  string `json:"capabilityDigest"`
	ClientNonce       string `json:"clientNonce"`
}
type relayFriendDecisionV7BatchReadRequest struct {
	Scope              relayCommunityAuthorityScope           `json:"scope"`
	RequesterID        string                                 `json:"requesterId"`
	RequestID          string                                 `json:"requestId"`
	RequestDigest      string                                 `json:"requestDigest"`
	GenesisRaw         string                                 `json:"genesisRaw"`
	IssuerPublicKey    string                                 `json:"issuerPublicKey"`
	ExpectedSuccessor  relayHostAuthorityHead                 `json:"expectedSuccessor"`
	RequestClientNonce string                                 `json:"requestClientNonce"`
	WorkerNonce        string                                 `json:"workerNonce"`
	ExpiresAtMS        int64                                  `json:"expiresAtMs"`
	Holders            []relayFriendDecisionV7BatchReadHolder `json:"holders"`
}
type relayFriendDecisionV7BatchReadResult struct {
	Verified           bool                   `json:"verified"`
	Successor          relayHostAuthorityHead `json:"successor"`
	RequestClientNonce string                 `json:"requestClientNonce"`
	WorkerNonce        string                 `json:"workerNonce"`
	AudienceCount      int                    `json:"audienceCount"`
	MarkerDigest       string                 `json:"markerDigest"`
}

func validFriendDecisionV7BatchReadRequest(input relayFriendDecisionV7BatchReadRequest) bool {
	if !input.Scope.valid() || !input.ExpectedSuccessor.valid() ||
		!validHexID(input.RequesterID, 64) || !validHexID(input.RequestID, 64) ||
		!validHexID(input.RequestDigest, 64) || !validHexID(input.RequestClientNonce, 64) ||
		!validHexID(input.WorkerNonce, 64) || input.RequestClientNonce == input.WorkerNonce ||
		len(input.Holders) < 1 || len(input.Holders) > 17 || len(input.GenesisRaw) < 2 ||
		len(input.GenesisRaw) > 2048 || !json.Valid([]byte(input.GenesisRaw)) ||
		len(input.IssuerPublicKey) != 43 ||
		input.ExpiresAtMS <= 0 || input.ExpiresAtMS > relayHostSafeInteger {
		return false
	}
	previous := ""
	digests := map[string]bool{}
	nonces := map[string]bool{}
	for _, holder := range input.Holders {
		if !validHexID(holder.RecipientDeviceID, 64) || holder.RecipientDeviceID <= previous ||
			!validHexID(holder.CapabilityDigest, 64) || !validHexID(holder.ClientNonce, 64) ||
			holder.ClientNonce == input.WorkerNonce ||
			digests[holder.CapabilityDigest] || nonces[holder.ClientNonce] {
			return false
		}
		previous = holder.RecipientDeviceID
		digests[holder.CapabilityDigest] = true
		nonces[holder.ClientNonce] = true
	}
	return true
}

func readFriendDecisionV7CommittedBatchDigests(ctx context.Context, tx *sql.Tx,
	input relayFriendDecisionV7BatchReadRequest, current relayHostAuthorityHead,
	hostKey ed25519.PublicKey, now time.Time) (relayFriendDecisionV7BatchReadResult, error) {
	var denied relayFriendDecisionV7BatchReadResult
	if ctx == nil || tx == nil || ctx.Err() != nil || !validFriendDecisionV7BatchReadRequest(input) ||
		current != input.ExpectedSuccessor || len(hostKey) != ed25519.PublicKeySize ||
		input.ExpiresAtMS <= now.UnixMilli() {
		return denied, errRelaySessionDenied
	}
	policyScope := relaypolicy.FriendCodeScope{RelayID: input.Scope.RelayID, GenerationID: input.Scope.GenerationID}
	decision, originalRaw, err := relaypolicy.ReadFriendDecisionCommitment(ctx, tx, policyScope, input.RequesterID, input.RequestID)
	if err != nil || decision.Phase != "ACTIVE" || decision.RequestDigest != input.RequestDigest {
		return denied, errRelaySessionDenied
	}
	var original relayFriendRequestCommitment
	if json.Unmarshal([]byte(originalRaw), &original) != nil {
		return denied, errRelaySessionDenied
	}
	audience, err := readVerifiedFriendDecisionV7Holders(ctx, tx, policyScope, decision, original, json.RawMessage(input.GenesisRaw))
	if err != nil || len(audience) != len(input.Holders) {
		return denied, errRelaySessionDenied
	}
	audienceIDs := map[string]bool{}
	for _, holder := range audience {
		audienceIDs[holder.DeviceID] = true
	}
	leases := make([]relayFriendDecisionV7HolderLease, 0, len(input.Holders))
	rawLeases := make([]string, 0, len(input.Holders))
	for _, holder := range input.Holders {
		if !audienceIDs[holder.RecipientDeviceID] {
			return denied, errRelaySessionDenied
		}
		digestBytes, err := hex.DecodeString(holder.CapabilityDigest)
		if err != nil || len(digestBytes) != 32 {
			return denied, errRelaySessionDenied
		}
		var digest [32]byte
		copy(digest[:], digestBytes)
		raw, savedGenesis, err := relaypolicy.ReadFriendDecisionV7LeaseMarker(ctx, tx, policyScope, digest)
		if err != nil || savedGenesis != string(input.GenesisRaw) {
			return denied, errRelaySessionDenied
		}
		var lease relayFriendDecisionV7HolderLease
		if json.Unmarshal([]byte(raw), &lease) != nil {
			return denied, errRelaySessionDenied
		}
		canonical, err := json.Marshal(lease)
		if err != nil || string(canonical) != raw || lease.CapabilityDigest != holder.CapabilityDigest ||
			lease.ClientNonce != holder.ClientNonce || lease.Holder.DeviceID != holder.RecipientDeviceID ||
			!lease.verifySignature(hostKey, now.UnixMilli()) || lease.Scope != input.Scope ||
			lease.Decision.RequesterID != decision.RequesterID || lease.Decision.RequestID != decision.RequestID ||
			lease.Decision.FriendRequestDigest != decision.RequestDigest ||
			lease.Decision.RecipientID != decision.RecipientID ||
			lease.Decision.CurrentDeviceID != decision.CurrentDeviceID ||
			lease.Decision.Epoch != decision.Epoch || lease.Decision.HeadDigest != decision.HeadDigest ||
			lease.Decision.PendingDigest != decision.PendingDigest ||
			lease.Decision.AckDigest != decision.AckDigest || lease.Decision.ClosedAtMS != decision.ClosedAtMS ||
			current.Revision != lease.Head.Revision+1 {
			return denied, errRelaySessionDenied
		}
		basis, until, err := readCurrentFriendDecisionV7LeaseBasis(ctx, tx, policyScope, decision,
			json.RawMessage(originalRaw), json.RawMessage(input.GenesisRaw), holder.RecipientDeviceID, holder.ClientNonce, now)
		if err != nil || basis != lease.Holder || input.ExpiresAtMS > until {
			return denied, errRelaySessionDenied
		}
		var expiry, revoked int64
		var senderDevice, senderGrant, recipientGrant string
		err = tx.QueryRowContext(ctx, `SELECT expires_at_ms,revoked_at_ms,sender_device_id,sender_grant_id,recipient_grant_id
   FROM main.relay_friend_opaque_capabilities WHERE relay_id=? AND generation_id=? AND secret_digest=?
   AND request_id=? AND sender_id=? AND recipient_id=? AND recipient_device_id=?`,
			input.Scope.RelayID, input.Scope.GenerationID, digest[:], input.RequestID, input.RequesterID,
			decision.RecipientID, holder.RecipientDeviceID).Scan(&expiry, &revoked, &senderDevice, &senderGrant, &recipientGrant)
		if err != nil || expiry != input.ExpiresAtMS || revoked != 0 || expiry <= now.UnixMilli() {
			return denied, errRelaySessionDenied
		}
		requesterDevice, currentGrant, err := relaypolicy.ReadFriendDecisionRequesterBasis(ctx, tx, policyScope,
			input.RequesterID, input.RequestID, decision.RecipientID)
		if err != nil || senderDevice != requesterDevice || senderGrant != currentGrant {
			return denied, errRelaySessionDenied
		}
		_, holderGrant, _, err := currentFriendDecisionV7HolderIdentity(ctx, tx, policyScope,
			friendEventFenceHolder{DeviceID: basis.DeviceID, DeviceKey: basis.DeviceKey}, decision.RecipientID, now)
		if err != nil || holderGrant != recipientGrant {
			return denied, errRelaySessionDenied
		}
		leases = append(leases, lease)
		rawLeases = append(rawLeases, raw)
	}
	for index, lease := range leases {
		if lease.Budget.AudienceCount != len(leases) || lease.Decision != leases[0].Decision ||
			lease.Lineage != leases[0].Lineage || lease.Budget != leases[0].Budget ||
			lease.Head != leases[0].Head || (index > 0 && lease.Holder.DeviceID <= leases[index-1].Holder.DeviceID) {
			return denied, errRelaySessionDenied
		}
	}
	if current.Operation == leases[0].Head.Operation || current.Digest == leases[0].Head.Digest {
		return denied, errRelaySessionDenied
	}
	markerBytes, err := json.Marshal(rawLeases)
	if err != nil {
		return denied, errRelaySessionDenied
	}
	markerHash := sha256.Sum256(markerBytes)
	return relayFriendDecisionV7BatchReadResult{Verified: true, Successor: current,
		RequestClientNonce: input.RequestClientNonce, WorkerNonce: input.WorkerNonce,
		AudienceCount: len(leases), MarkerDigest: hex.EncodeToString(markerHash[:])}, nil
}

func verifyFriendDecisionV7CommittedBatchSnapshot(ctx context.Context, path string,
	raw []byte, clock func() time.Time) (relayFriendDecisionV7BatchReadResult, error) {
	var denied relayFriendDecisionV7BatchReadResult
	if ctx == nil || ctx.Err() != nil || path == "" || clock == nil || len(raw) == 0 || len(raw) > 8192 {
		return denied, errFriendDecisionVerifyWorker
	}
	object, err := decodeRelayDenyPolicyObject(raw, "scope", "requesterId", "requestId", "requestDigest",
		"genesisRaw", "issuerPublicKey", "expectedSuccessor", "requestClientNonce", "workerNonce",
		"expiresAtMs", "holders")
	if err != nil {
		return denied, errFriendDecisionVerifyWorker
	}
	if _, err = decodeRelayDenyPolicyObject(object["scope"], "project", "serverId", "cutoverDigest", "relayId", "generationId"); err != nil {
		return denied, errFriendDecisionVerifyWorker
	}
	if _, err = decodeRelayDenyPolicyObject(object["expectedSuccessor"], "revision", "operation", "digest"); err != nil {
		return denied, errFriendDecisionVerifyWorker
	}
	var holderRaw []json.RawMessage
	if json.Unmarshal(object["holders"], &holderRaw) != nil || len(holderRaw) < 1 || len(holderRaw) > 17 {
		return denied, errFriendDecisionVerifyWorker
	}
	for _, item := range holderRaw {
		if _, err = decodeRelayDenyPolicyObject(item, "recipientDeviceId", "capabilityDigest", "clientNonce"); err != nil {
			return denied, errFriendDecisionVerifyWorker
		}
	}
	var input relayFriendDecisionV7BatchReadRequest
	if json.Unmarshal(raw, &input) != nil || !validFriendDecisionV7BatchReadRequest(input) {
		return denied, errFriendDecisionVerifyWorker
	}
	key, err := base64.RawURLEncoding.DecodeString(input.IssuerPublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize ||
		base64.RawURLEncoding.EncodeToString(key) != input.IssuerPublicKey {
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
	if verifyCommunityDisclosureScopeSnapshot(ctx, tx, input.Scope) != nil {
		return denied, errFriendDecisionVerifyWorker
	}
	markers, err := relayStrictRouteTablePresent(ctx, tx, relaypolicy.FriendDecisionV7LeaseMarkerTable)
	if err != nil || !markers {
		return denied, errFriendDecisionVerifyWorker
	}
	authority := relayAuthorityDatabase{db: db, scope: relaypolicy.FriendCodeScope{
		RelayID: input.Scope.RelayID, GenerationID: input.Scope.GenerationID},
		maxRows: relayStartupMaxAuthorityRows, protocol: 8}
	current, err := authority.current(ctx, tx)
	if err != nil || current != input.ExpectedSuccessor {
		return denied, errFriendDecisionVerifyWorker
	}
	result, err := readFriendDecisionV7CommittedBatchDigests(ctx, tx, input, current, ed25519.PublicKey(key), clock())
	if err != nil || tx.Commit() != nil || ctx.Err() != nil {
		return denied, errFriendDecisionVerifyWorker
	}
	return result, nil
}

func runFriendDecisionV7CommittedBatchVerifyWorker() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 8193))
	if err != nil || len(raw) > 8192 {
		return errFriendDecisionVerifyWorker
	}
	result, err := verifyFriendDecisionV7CommittedBatchSnapshot(ctx,
		filepath.Join(stateDir(), membershipDatabaseFile), bytes.TrimSpace(raw), time.Now)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
