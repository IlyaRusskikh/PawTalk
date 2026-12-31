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
	"errors"
	"slices"
	"strconv"

	"pawtalk/server/internal/relaypolicy"
)

var errRelayFriendDecisionTransferAlreadyCommitted = errors.New("friend decision transfer already committed")

type relayFriendDecisionTransfer struct {
	Version      int                             `json:"version"`
	Scope        relayFriendDecisionGenesisScope `json:"scope"`
	FromEpoch    int                             `json:"fromEpoch"`
	ToEpoch      int                             `json:"toEpoch"`
	FromDeviceID string                          `json:"fromDeviceId"`
	ToDeviceID   string                          `json:"toDeviceId"`
	ToDeviceKey  string                          `json:"toDeviceKey"`
	RosterHead   string                          `json:"rosterHead"`
	Predecessor  string                          `json:"predecessor"`
	IssuedAtMS   int64                           `json:"issuedAtMs"`
	ExpiresAtMS  int64                           `json:"expiresAtMs"`
	Signature    string                          `json:"signature"`
}

type relayFriendDecisionRequesterAck struct {
	Version       int    `json:"version"`
	Kind          string `json:"kind"`
	RequestID     string `json:"requestId"`
	RequestDigest string `json:"requestDigest"`
	IntentDigest  string `json:"intentDigest"`
	FromEpoch     int    `json:"fromEpoch"`
	ToEpoch       int    `json:"toEpoch"`
	FromDeviceID  string `json:"fromDeviceId"`
	ToDeviceID    string `json:"toDeviceId"`
	Predecessor   string `json:"predecessor"`
	IssuedAtMS    int64  `json:"issuedAtMs"`
	Signature     string `json:"signature"`
}

type relayFriendDecisionTransferConfirmation struct {
	Version            int                             `json:"version"`
	Scope              relayFriendDecisionGenesisScope `json:"scope"`
	TransferDigest     string                          `json:"transferDigest"`
	RequesterAckDigest string                          `json:"requesterAckDigest"`
	DeviceID           string                          `json:"deviceId"`
	IssuedAtMS         int64                           `json:"issuedAtMs"`
	Signature          string                          `json:"signature"`
}

func verifyRelayFriendDecisionConfirmation(raw json.RawMessage, transfer relayFriendDecisionTransfer,
	transferDigest, ackDigest string, nowMS int64, protocol int) (string, error) {
	if len(raw) < 2 || len(raw) > 2048 || !validHexID(transferDigest, 64) || !validHexID(ackDigest, 64) {
		return "", errRelaySessionDenied
	}
	object, err := decodeRelayDenyPolicyObject(raw, "version", "scope", "transferDigest",
		"requesterAckDigest", "deviceId", "issuedAtMs", "signature")
	if err != nil {
		return "", errRelaySessionDenied
	}
	if _, err := decodeRelayDenyPolicyObject(object["scope"], "localProfileId", "peerProfileId",
		"requestId", "requestDigest"); err != nil {
		return "", errRelaySessionDenied
	}
	var proof relayFriendDecisionTransferConfirmation
	if json.Unmarshal(raw, &proof) != nil || proof.Version != 1 ||
		proof.Scope != transfer.Scope || proof.TransferDigest != transferDigest ||
		proof.RequesterAckDigest != ackDigest || proof.DeviceID != transfer.ToDeviceID ||
		proof.IssuedAtMS < transfer.IssuedAtMS || proof.IssuedAtMS > nowMS ||
		proof.IssuedAtMS >= transfer.ExpiresAtMS {
		return "", errRelaySessionDenied
	}
	canonical, err := json.Marshal(proof)
	if err != nil || !bytes.Equal(raw, canonical) {
		return "", errRelaySessionDenied
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(transfer.ToDeviceKey)
	signature, sigErr := base64.RawURLEncoding.Strict().DecodeString(proof.Signature)
	if err != nil || len(key) != ed25519.PublicKeySize || sigErr != nil ||
		len(signature) != ed25519.SignatureSize ||
		base64.RawURLEncoding.EncodeToString(signature) != proof.Signature {
		return "", errRelaySessionDenied
	}
	scope, err := json.Marshal([]string{proof.Scope.LocalProfileID, proof.Scope.PeerProfileID,
		proof.Scope.RequestID, proof.Scope.RequestDigest})
	if err != nil {
		return "", errRelaySessionDenied
	}
	frame, err := relayFriendDecisionSignatureFrame(protocol, "confirm", string(scope),
		proof.TransferDigest, proof.RequesterAckDigest, proof.DeviceID,
		strconv.FormatInt(proof.IssuedAtMS, 10))
	if err != nil || !ed25519.Verify(key, frame, signature) {
		return "", errRelaySessionDenied
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

func verifyRelayFriendDecisionRequesterAck(raw json.RawMessage, transfer relayFriendDecisionTransfer,
	transferDigest, requesterRoot string, nowMS int64) (string, error) {
	if len(raw) < 2 || len(raw) > 2048 || !validHexID(transferDigest, 64) {
		return "", errRelaySessionDenied
	}
	if _, err := decodeRelayDenyPolicyObject(raw, "version", "kind", "requestId", "requestDigest",
		"intentDigest", "fromEpoch", "toEpoch", "fromDeviceId", "toDeviceId", "predecessor",
		"issuedAtMs", "signature"); err != nil {
		return "", errRelaySessionDenied
	}
	var proof relayFriendDecisionRequesterAck
	if json.Unmarshal(raw, &proof) != nil || proof.Version != 1 || proof.Kind != "handoff-ack" ||
		proof.RequestID != transfer.Scope.RequestID || proof.RequestDigest != transfer.Scope.RequestDigest ||
		proof.IntentDigest != transferDigest || proof.FromEpoch != transfer.FromEpoch ||
		proof.ToEpoch != transfer.ToEpoch || proof.FromDeviceID != transfer.FromDeviceID ||
		proof.ToDeviceID != transfer.ToDeviceID || proof.Predecessor != transfer.Predecessor ||
		proof.IssuedAtMS < transfer.IssuedAtMS || proof.IssuedAtMS > nowMS ||
		proof.IssuedAtMS >= transfer.ExpiresAtMS {
		return "", errRelaySessionDenied
	}
	canonical, err := json.Marshal(proof)
	if err != nil || !bytes.Equal(raw, canonical) {
		return "", errRelaySessionDenied
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(requesterRoot)
	signature, sigErr := base64.RawURLEncoding.Strict().DecodeString(proof.Signature)
	if err != nil || len(key) != ed25519.PublicKeySize || sigErr != nil ||
		len(signature) != ed25519.SignatureSize ||
		base64.RawURLEncoding.EncodeToString(signature) != proof.Signature {
		return "", errRelaySessionDenied
	}
	frame, err := signatureFrame("pawtalk-friends-preaccept-decision-ack-v1",
		proof.RequestID, proof.RequestDigest, proof.IntentDigest,
		strconv.Itoa(proof.FromEpoch), strconv.Itoa(proof.ToEpoch), proof.FromDeviceID,
		proof.ToDeviceID, proof.Predecessor, strconv.FormatInt(proof.IssuedAtMS, 10))
	if err != nil || !ed25519.Verify(key, frame, signature) {
		return "", errRelaySessionDenied
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

func verifyRelayFriendDecisionTransfer(raw json.RawMessage, current relaypolicy.FriendDecisionHead,
	roster storedRelayRoster, nowMS, untilMS int64, protocol int) (relayFriendDecisionTransfer, string, error) {
	var proof relayFriendDecisionTransfer
	if len(raw) < 2 || len(raw) > 2048 ||
		(current.Phase != "ACTIVE" && current.Phase != "TRANSFERRING") ||
		(current.Phase == "ACTIVE" && (current.PendingDigest != "" || current.AckDigest != "")) ||
		current.ClosedAtMS != 0 ||
		current.Epoch < 1 || current.Epoch >= 17 || roster.quarantined || nowMS >= untilMS {
		return proof, "", errRelaySessionDenied
	}
	object, err := decodeRelayDenyPolicyObject(raw, "version", "scope", "fromEpoch", "toEpoch",
		"fromDeviceId", "toDeviceId", "toDeviceKey", "rosterHead", "predecessor",
		"issuedAtMs", "expiresAtMs", "signature")
	if err != nil {
		return proof, "", errRelaySessionDenied
	}
	if _, err := decodeRelayDenyPolicyObject(object["scope"], "localProfileId", "peerProfileId",
		"requestId", "requestDigest"); err != nil || json.Unmarshal(raw, &proof) != nil ||
		proof.Version != 1 || proof.Scope.LocalProfileID != current.RecipientID ||
		proof.Scope.PeerProfileID != current.RequesterID || proof.Scope.RequestID != current.RequestID ||
		proof.Scope.RequestDigest != current.RequestDigest || proof.FromEpoch != current.Epoch ||
		proof.ToEpoch != current.Epoch+1 || proof.FromDeviceID != current.CurrentDeviceID ||
		proof.ToDeviceID == proof.FromDeviceID || proof.RosterHead != roster.head ||
		proof.Predecessor != current.HeadDigest || proof.IssuedAtMS <= 0 ||
		proof.IssuedAtMS > nowMS || proof.ExpiresAtMS <= nowMS || proof.ExpiresAtMS > untilMS ||
		proof.ExpiresAtMS <= proof.IssuedAtMS {
		return relayFriendDecisionTransfer{}, "", errRelaySessionDenied
	}
	canonical, err := json.Marshal(proof)
	if err != nil || !bytes.Equal(raw, canonical) {
		return relayFriendDecisionTransfer{}, "", errRelaySessionDenied
	}
	from := slices.IndexFunc(roster.proof.Record.Devices, func(device relayRosterDevice) bool {
		return device.DeviceID == proof.FromDeviceID
	})
	to := slices.IndexFunc(roster.proof.Record.Devices, func(device relayRosterDevice) bool {
		return device.DeviceID == proof.ToDeviceID && device.DeviceKey == proof.ToDeviceKey
	})
	if from < 0 || to < 0 {
		return relayFriendDecisionTransfer{}, "", errRelaySessionDenied
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(roster.proof.Record.Devices[from].DeviceKey)
	toKey, toErr := base64.RawURLEncoding.Strict().DecodeString(proof.ToDeviceKey)
	if err != nil || len(key) != ed25519.PublicKeySize || toErr != nil ||
		len(toKey) != ed25519.PublicKeySize || publicKeyID(toKey) != proof.ToDeviceID ||
		base64.RawURLEncoding.EncodeToString(toKey) != proof.ToDeviceKey {
		return relayFriendDecisionTransfer{}, "", errRelaySessionDenied
	}
	scope, err := json.Marshal([]string{proof.Scope.LocalProfileID, proof.Scope.PeerProfileID,
		proof.Scope.RequestID, proof.Scope.RequestDigest})
	if err != nil {
		return relayFriendDecisionTransfer{}, "", errRelaySessionDenied
	}
	frame, err := relayFriendDecisionSignatureFrame(protocol, "transfer", string(scope),
		strconv.Itoa(proof.FromEpoch), strconv.Itoa(proof.ToEpoch), proof.FromDeviceID,
		proof.ToDeviceID, proof.ToDeviceKey, proof.RosterHead, proof.Predecessor,
		strconv.FormatInt(proof.IssuedAtMS, 10), strconv.FormatInt(proof.ExpiresAtMS, 10))
	signature, signatureErr := base64.RawURLEncoding.Strict().DecodeString(proof.Signature)
	if err != nil || signatureErr != nil || len(signature) != ed25519.SignatureSize ||
		base64.RawURLEncoding.EncodeToString(signature) != proof.Signature ||
		!ed25519.Verify(key, frame, signature) {
		return relayFriendDecisionTransfer{}, "", errRelaySessionDenied
	}
	digest := sha256.Sum256(raw)
	return proof, hex.EncodeToString(digest[:]), nil
}

// Begin only reserves a Host-pinned transfer. No new holder can accept until
// the requester ACK and the successor's signed confirmation are both checked.
func (mailbox relayDeviceMailbox) beginFriendDecisionTransfer(ctx context.Context, binding [32]byte,
	credential, requesterID, requestID string, raw json.RawMessage) error {
	if mailbox.gate == nil || (mailbox.gate.authority.protocol != 5 && mailbox.gate.authority.protocol != 6) || mailbox.friendRequests == nil ||
		mailbox.signalPreKeys == nil || binding == [32]byte{} || !validHexID(requesterID, 64) ||
		!validHexID(requestID, 64) {
		return errRelaySessionDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	operation, err := randomHex(32)
	if err != nil {
		return err
	}
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestReceive)
		if err != nil {
			return err
		}
		current, commitmentRaw, err := relaypolicy.ReadFriendDecisionCommitment(ctx, tx,
			gate.authority.scope, requesterID, requestID)
		if err != nil || current.RecipientID != session.Claim.ProfileID ||
			current.CurrentDeviceID != session.Claim.DeviceID {
			return errRelaySessionDenied
		}
		var commitment relayFriendRequestCommitment
		if json.Unmarshal([]byte(commitmentRaw), &commitment) != nil {
			return errRelaySessionDenied
		}
		if _, _, err := verifyRelayFriendRequestCommitment(json.RawMessage(commitmentRaw),
			gate.authority.scope, requesterID, current.RecipientID, commitment.RecipientDeviceID,
			requestID, commitment.ExpiresAtMS); err != nil || commitment.RequestDigest != current.RequestDigest {
			return errRelaySessionDenied
		}
		roster, err := loadRelayRoster(ctx, tx, gate.authority.scope, current.RecipientID)
		if err != nil || roster.quarantined || roster.head != session.Claim.RosterHead {
			return errRelaySessionDenied
		}
		grantUntil, err := relaypolicy.ActiveGrantExpiry(ctx, tx, gate.clock().UnixMilli(),
			session.Claim.ProfileID, session.GrantID)
		if err != nil {
			return err
		}
		_, digest, err := verifyRelayFriendDecisionTransfer(raw, current, roster,
			gate.clock().UnixMilli(), min(commitment.ExpiresAtMS, roster.proof.Record.ExpiresMS, grantUntil),
			gate.authority.protocol)
		if err != nil {
			return err
		}
		if current.Phase == "TRANSFERRING" && current.PendingDigest == digest {
			return errRelayFriendDecisionTransferAlreadyCommitted
		}
		if !gate.runtime.matchesHostObservation(gate.project, observation.head, observation) {
			return errRelaySessionDenied
		}
		return relaypolicy.BeginFriendDecisionTransfer(ctx, tx, gate.authority.scope, current, digest)
	})
	if errors.Is(err, errRelayFriendDecisionTransferAlreadyCommitted) && !gate.runtime.authorityUncertain {
		return nil
	}
	return err
}

var errRelayFriendDecisionAckAlreadyCommitted = errors.New("friend decision requester ACK already committed")

// The requester ACK must come from the original exact request device. Its
// root signature covers the same Host-pinned transfer that the recipient saw.
func (mailbox relayDeviceMailbox) acknowledgeFriendDecisionTransfer(ctx context.Context, binding [32]byte,
	credential, requesterID, requestID string, transferRaw, ackRaw json.RawMessage) error {
	if mailbox.gate == nil || (mailbox.gate.authority.protocol != 5 && mailbox.gate.authority.protocol != 6) || mailbox.friendRequests == nil ||
		mailbox.signalPreKeys == nil || binding == [32]byte{} || !validHexID(requesterID, 64) ||
		!validHexID(requestID, 64) {
		return errRelaySessionDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	operation, err := randomHex(32)
	if err != nil {
		return err
	}
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestSubmit)
		if err != nil || session.Claim.ProfileID != requesterID {
			return errRelaySessionDenied
		}
		current, commitmentRaw, err := relaypolicy.ReadFriendDecisionCommitment(ctx, tx,
			gate.authority.scope, requesterID, requestID)
		if err != nil || current.Phase != "TRANSFERRING" || current.PendingDigest == "" {
			return errRelaySessionDenied
		}
		var commitment relayFriendRequestCommitment
		if json.Unmarshal([]byte(commitmentRaw), &commitment) != nil {
			return errRelaySessionDenied
		}
		if _, _, err := verifyRelayFriendRequestCommitment(json.RawMessage(commitmentRaw),
			gate.authority.scope, requesterID, current.RecipientID, commitment.RecipientDeviceID,
			requestID, commitment.ExpiresAtMS); err != nil || commitment.RequestDigest != current.RequestDigest {
			return errRelaySessionDenied
		}
		originalDevice, originalGrant, err := relaypolicy.ReadFriendDecisionRequesterBasis(ctx, tx, gate.authority.scope,
			requesterID, requestID, current.RecipientID)
		if err != nil || originalDevice != session.Claim.DeviceID || originalGrant != session.GrantID {
			return errRelaySessionDenied
		}
		requesterRoster, err := loadRelayRoster(ctx, tx, gate.authority.scope, requesterID)
		if err != nil || requesterRoster.quarantined || requesterRoster.head != session.Claim.RosterHead {
			return errRelaySessionDenied
		}
		recipientRoster, err := loadRelayRoster(ctx, tx, gate.authority.scope, current.RecipientID)
		if err != nil || recipientRoster.quarantined {
			return errRelaySessionDenied
		}
		grantUntil, err := relaypolicy.ActiveGrantExpiry(ctx, tx, gate.clock().UnixMilli(), requesterID, session.GrantID)
		if err != nil {
			return err
		}
		transfer, transferDigest, err := verifyRelayFriendDecisionTransfer(transferRaw, current,
			recipientRoster, gate.clock().UnixMilli(), min(commitment.ExpiresAtMS,
				recipientRoster.proof.Record.ExpiresMS, requesterRoster.proof.Record.ExpiresMS, grantUntil),
			gate.authority.protocol)
		if err != nil || transferDigest != current.PendingDigest {
			return errRelaySessionDenied
		}
		ackDigest, err := verifyRelayFriendDecisionRequesterAck(ackRaw, transfer, transferDigest,
			commitment.RequesterRoot, gate.clock().UnixMilli())
		if err != nil {
			return err
		}
		if current.AckDigest == ackDigest {
			return errRelayFriendDecisionAckAlreadyCommitted
		}
		if !gate.runtime.matchesHostObservation(gate.project, observation.head, observation) {
			return errRelaySessionDenied
		}
		return relaypolicy.RecordFriendDecisionAck(ctx, tx, gate.authority.scope, current, ackDigest)
	})
	if errors.Is(err, errRelayFriendDecisionAckAlreadyCommitted) && !gate.runtime.authorityUncertain {
		return nil
	}
	return err
}

var errRelayFriendDecisionConfirmationAlreadyCommitted = errors.New("friend decision successor confirmation already committed")

// The successor gets the lease only after the Host has pinned the exact
// requester ACK. The original request grant and author must remain current.
func (mailbox relayDeviceMailbox) confirmFriendDecisionTransfer(ctx context.Context, binding [32]byte,
	credential, requesterID, requestID string, transferRaw, ackRaw, confirmationRaw json.RawMessage) error {
	if mailbox.gate == nil || (mailbox.gate.authority.protocol != 5 && mailbox.gate.authority.protocol != 6) || mailbox.friendRequests == nil ||
		mailbox.signalPreKeys == nil || binding == [32]byte{} || !validHexID(requesterID, 64) ||
		!validHexID(requestID, 64) {
		return errRelaySessionDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	operation, err := randomHex(32)
	if err != nil {
		return err
	}
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestReceive)
		if err != nil {
			return err
		}
		current, commitmentRaw, err := relaypolicy.ReadFriendDecisionCommitment(ctx, tx,
			gate.authority.scope, requesterID, requestID)
		if err != nil || current.RecipientID != session.Claim.ProfileID ||
			(current.Phase != "TRANSFERRING" && current.Phase != "ACTIVE") {
			return errRelaySessionDenied
		}
		var commitment relayFriendRequestCommitment
		if json.Unmarshal([]byte(commitmentRaw), &commitment) != nil {
			return errRelaySessionDenied
		}
		if _, _, err := verifyRelayFriendRequestCommitment(json.RawMessage(commitmentRaw),
			gate.authority.scope, requesterID, current.RecipientID, commitment.RecipientDeviceID,
			requestID, commitment.ExpiresAtMS); err != nil || commitment.RequestDigest != current.RequestDigest {
			return errRelaySessionDenied
		}
		originalDevice, originalGrant, err := relaypolicy.ReadFriendDecisionRequesterBasis(ctx, tx,
			gate.authority.scope, requesterID, requestID, current.RecipientID)
		if err != nil {
			return errRelaySessionDenied
		}
		requesterRoster, err := loadRelayRoster(ctx, tx, gate.authority.scope, requesterID)
		if err != nil || requesterRoster.quarantined ||
			slices.IndexFunc(requesterRoster.proof.Record.Devices,
				func(device relayRosterDevice) bool { return device.DeviceID == originalDevice }) < 0 {
			return errRelaySessionDenied
		}
		recipientRoster, err := loadRelayRoster(ctx, tx, gate.authority.scope, current.RecipientID)
		if err != nil || recipientRoster.quarantined || recipientRoster.head != session.Claim.RosterHead {
			return errRelaySessionDenied
		}
		nowMS := gate.clock().UnixMilli()
		requesterUntil, err := relaypolicy.ActiveGrantExpiry(ctx, tx, nowMS, requesterID, originalGrant)
		if err != nil {
			return err
		}
		recipientUntil, err := relaypolicy.ActiveGrantExpiry(ctx, tx, nowMS,
			session.Claim.ProfileID, session.GrantID)
		if err != nil {
			return err
		}
		// A completed exact retry has a new epoch/head; only an identical
		// previously verified confirmation can be acknowledged again.
		var transfer relayFriendDecisionTransfer
		if json.Unmarshal(transferRaw, &transfer) != nil {
			return errRelaySessionDenied
		}
		transferDigestBytes := sha256.Sum256(transferRaw)
		transferDigest := hex.EncodeToString(transferDigestBytes[:])
		ackDigestBytes := sha256.Sum256(ackRaw)
		ackDigest := hex.EncodeToString(ackDigestBytes[:])
		confirmationDigest, err := verifyRelayFriendDecisionConfirmation(confirmationRaw, transfer,
			transferDigest, ackDigest, nowMS, gate.authority.protocol)
		if err != nil {
			return err
		}
		if current.Phase == "ACTIVE" && current.Epoch == transfer.ToEpoch &&
			current.CurrentDeviceID == transfer.ToDeviceID && current.HeadDigest == confirmationDigest &&
			current.ClosedAtMS == 0 && nowMS < min(commitment.ExpiresAtMS, requesterUntil, recipientUntil,
			requesterRoster.proof.Record.ExpiresMS, recipientRoster.proof.Record.ExpiresMS) {
			return errRelayFriendDecisionConfirmationAlreadyCommitted
		}
		if current.Phase != "TRANSFERRING" || transfer.ToDeviceID != session.Claim.DeviceID ||
			current.PendingDigest != transferDigest || current.AckDigest != ackDigest {
			return errRelaySessionDenied
		}
		transfer, _, err = verifyRelayFriendDecisionTransfer(transferRaw, current, recipientRoster,
			nowMS, min(commitment.ExpiresAtMS, requesterUntil, recipientUntil,
				requesterRoster.proof.Record.ExpiresMS, recipientRoster.proof.Record.ExpiresMS),
			gate.authority.protocol)
		if err != nil {
			return err
		}
		if _, err := verifyRelayFriendDecisionRequesterAck(ackRaw, transfer, transferDigest,
			commitment.RequesterRoot, nowMS); err != nil {
			return err
		}
		if !gate.runtime.matchesHostObservation(gate.project, observation.head, observation) {
			return errRelaySessionDenied
		}
		return relaypolicy.ConfirmFriendDecisionTransfer(ctx, tx, gate.authority.scope, current,
			transfer.ToDeviceID, confirmationDigest)
	})
	if errors.Is(err, errRelayFriendDecisionConfirmationAlreadyCommitted) && !gate.runtime.authorityUncertain {
		return nil
	}
	return err
}
