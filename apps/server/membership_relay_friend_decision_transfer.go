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

func verifyRelayFriendDecisionTransfer(raw json.RawMessage, current relaypolicy.FriendDecisionHead,
	roster storedRelayRoster, nowMS, untilMS int64) (relayFriendDecisionTransfer, string, error) {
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
	frame, err := signatureFrame("pawtalk-friends-preaccept-decision-v1", "transfer", string(scope),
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
	if mailbox.gate == nil || mailbox.gate.authority.protocol != 5 || mailbox.friendRequests == nil ||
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
			gate.clock().UnixMilli(), min(commitment.ExpiresAtMS, roster.proof.Record.ExpiresMS, grantUntil))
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
