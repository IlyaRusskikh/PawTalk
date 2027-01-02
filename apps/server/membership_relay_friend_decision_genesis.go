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
	"time"

	"pawtalk/server/internal/relaypolicy"
)

var errRelayFriendDecisionGenesisAlreadyCommitted = errors.New("friend decision genesis already committed")

type relayFriendDecisionGenesisScope struct {
	LocalProfileID string `json:"localProfileId"`
	PeerProfileID  string `json:"peerProfileId"`
	RequestID      string `json:"requestId"`
	RequestDigest  string `json:"requestDigest"`
}

type relayFriendDecisionGenesis struct {
	Version         int                             `json:"version"`
	Scope           relayFriendDecisionGenesisScope `json:"scope"`
	HolderDeviceID  string                          `json:"holderDeviceId"`
	HolderDeviceKey string                          `json:"holderDeviceKey"`
	RosterHead      string                          `json:"rosterHead"`
	IssuedAtMS      int64                           `json:"issuedAtMs"`
	ExpiresAtMS     int64                           `json:"expiresAtMs"`
	Signature       string                          `json:"signature"`
}

func verifyRelayFriendDecisionGenesis(raw json.RawMessage, pending relaypolicy.FriendDecisionHead,
	current storedRelayRoster, now time.Time, untilMS int64, protocol int) (string, error) {
	if len(raw) < 2 || len(raw) > 2048 ||
		!((pending.Phase == "PENDING" && pending.Epoch == 0) ||
			(pending.Phase == "ACTIVE" && pending.Epoch == 1)) ||
		current.quarantined || now.UnixMilli() >= untilMS {
		return "", errRelaySessionDenied
	}
	object, err := decodeRelayDenyPolicyObject(raw, "version", "scope", "holderDeviceId",
		"holderDeviceKey", "rosterHead", "issuedAtMs", "expiresAtMs", "signature")
	if err != nil {
		return "", errRelaySessionDenied
	}
	if _, err := decodeRelayDenyPolicyObject(object["scope"], "localProfileId", "peerProfileId",
		"requestId", "requestDigest"); err != nil {
		return "", errRelaySessionDenied
	}
	var proof relayFriendDecisionGenesis
	if json.Unmarshal(raw, &proof) != nil || proof.Version != 1 ||
		proof.Scope.LocalProfileID != pending.RecipientID || proof.Scope.PeerProfileID != pending.RequesterID ||
		proof.Scope.RequestID != pending.RequestID || proof.Scope.RequestDigest != pending.RequestDigest ||
		proof.HolderDeviceID != pending.CurrentDeviceID || proof.RosterHead != current.head ||
		proof.IssuedAtMS <= 0 || proof.IssuedAtMS > now.UnixMilli() || proof.ExpiresAtMS <= now.UnixMilli() ||
		proof.ExpiresAtMS > untilMS || proof.ExpiresAtMS <= proof.IssuedAtMS {
		return "", errRelaySessionDenied
	}
	encoded, err := json.Marshal(proof)
	if err != nil || !bytes.Equal(encoded, raw) {
		return "", errRelaySessionDenied
	}
	index := slices.IndexFunc(current.proof.Record.Devices, func(device relayRosterDevice) bool {
		return device.DeviceID == proof.HolderDeviceID && device.DeviceKey == proof.HolderDeviceKey
	})
	if index < 0 {
		return "", errRelaySessionDenied
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(proof.HolderDeviceKey)
	if err != nil || len(key) != ed25519.PublicKeySize ||
		base64.RawURLEncoding.EncodeToString(key) != proof.HolderDeviceKey ||
		publicKeyID(key) != proof.HolderDeviceID {
		return "", errRelaySessionDenied
	}
	scope, err := json.Marshal([]string{proof.Scope.LocalProfileID, proof.Scope.PeerProfileID,
		proof.Scope.RequestID, proof.Scope.RequestDigest})
	if err != nil {
		return "", errRelaySessionDenied
	}
	frame, err := relayFriendDecisionSignatureFrame(protocol, "genesis", string(scope),
		proof.HolderDeviceID, proof.HolderDeviceKey, proof.RosterHead,
		strconv.FormatInt(proof.IssuedAtMS, 10), strconv.FormatInt(proof.ExpiresAtMS, 10))
	if err != nil {
		return "", errRelaySessionDenied
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(proof.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize ||
		base64.RawURLEncoding.EncodeToString(signature) != proof.Signature ||
		!ed25519.Verify(key, frame, signature) {
		return "", errRelaySessionDenied
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

// Only the exact authenticated recipient device may nominate an epoch-one
// holder. This ledger transition does not issue any ordinary DM route.
func (mailbox relayDeviceMailbox) confirmFriendDecisionGenesis(ctx context.Context, binding [32]byte,
	credential, requesterID, requestID string, raw json.RawMessage) error {
	if !mailbox.friendDecisionMutationAllowed() || mailbox.friendRequests == nil ||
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
		now := gate.clock()
		address, requestUntil, err := relaypolicy.ReadPublishedFriendRequestAddress(ctx, tx,
			gate.authority.scope, now, relaypolicy.FriendRequestDeliveryTarget{
				RequesterID: requesterID, RequestID: requestID, RecipientID: session.Claim.ProfileID,
				RecipientDeviceID: session.Claim.DeviceID}, session.GrantID)
		if err != nil {
			return err
		}
		pending, commitmentRaw, err := relaypolicy.ReadFriendDecisionCommitment(ctx, tx,
			gate.authority.scope, requesterID, requestID)
		if err != nil || pending.RecipientID != session.Claim.ProfileID ||
			pending.CurrentDeviceID != session.Claim.DeviceID {
			return errRelaySessionDenied
		}
		var candidate relayFriendRequestCommitment
		if json.Unmarshal([]byte(commitmentRaw), &candidate) != nil {
			return errRelaySessionDenied
		}
		commitment, commitmentDigest, err := verifyRelayFriendRequestCommitment(json.RawMessage(commitmentRaw),
			gate.authority.scope, requesterID, session.Claim.ProfileID, session.Claim.DeviceID,
			requestID, candidate.ExpiresAtMS)
		if err != nil || commitment.RequestDigest != pending.RequestDigest ||
			address.RequesterDeviceID == "" {
			return errRelaySessionDenied
		}
		roster, err := loadRelayRoster(ctx, tx, gate.authority.scope, session.Claim.ProfileID)
		if err != nil || roster.quarantined || roster.head != session.Claim.RosterHead {
			return errRelaySessionDenied
		}
		grantUntil, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(),
			session.Claim.ProfileID, session.GrantID)
		if err != nil {
			return err
		}
		// The exact signed proof is durable and may be retried under a fresh
		// authenticated receive session after a lost response. The current
		// session is checked above; its expiry is not a bound on the proof.
		until := min(requestUntil.UnixMilli(), candidate.ExpiresAtMS,
			roster.proof.Record.ExpiresMS, grantUntil)
		var genesisDigest string
		if gate.authority.protocol == 7 {
			checkPending := pending
			if pending.Phase == "ACTIVE" && pending.Epoch == 1 {
				checkPending.Phase = "PENDING"
				checkPending.Epoch = 0
			}
			genesisDigest, err = verifyFriendDecisionV7Genesis(raw, checkPending, roster,
				now.UnixMilli(), until)
		} else {
			genesisDigest, err = verifyRelayFriendDecisionGenesis(raw, pending, roster, now, until,
				gate.authority.protocol)
		}
		if err != nil {
			return err
		}
		if pending.Phase == "ACTIVE" && pending.Epoch == 1 && pending.HeadDigest == genesisDigest {
			return errRelayFriendDecisionGenesisAlreadyCommitted
		}
		if pending.Phase != "PENDING" || pending.HeadDigest != commitmentDigest ||
			!gate.runtime.matchesHostObservation(gate.project, observation.head, observation) {
			return errRelaySessionDenied
		}
		if gate.authority.protocol == 7 {
			encoded, err := json.Marshal(roster.proof)
			if err != nil || relaypolicy.StoreFriendDecisionRosterProof(ctx, tx, gate.authority.scope,
				pending.RecipientID, roster.head, string(encoded)) != nil {
				return errRelaySessionDenied
			}
		}
		return relaypolicy.ConfirmFriendDecisionGenesis(ctx, tx, gate.authority.scope, pending, genesisDigest)
	})
	if errors.Is(err, errRelayFriendDecisionGenesisAlreadyCommitted) && !gate.runtime.authorityUncertain {
		return nil
	}
	return err
}
