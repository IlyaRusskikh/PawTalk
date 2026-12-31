package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayFriendRequestSenderProof struct {
	Proof             relaySignalIdentityProof      `json:"proof"`
	Roster            relayRosterProof              `json:"roster"`
	PreviousRoster    *relayRosterProof             `json:"previousRoster,omitempty"`
	VerifiedAtMS      int64                         `json:"verifiedAtMs,omitempty"`
	Chain             []relayRosterProof            `json:"-"`
	RequestCommitment *relayFriendRequestCommitment `json:"requestCommitment,omitempty"`
}

type relayFriendRosterChainRequest struct {
	KnownRevision int64
	KnownHead     string
	RosterHead    string
}

type relayFriendRosterChainReply struct {
	Chain []relayRosterProof `json:"chain"`
}

func resolveFriendRequestSenderProof(proof relaySignalIdentityProof, address relaypolicy.FriendRequestAddress,
	current storedRelayRoster, now time.Time) (relayFriendRequestSenderProof, error) {
	reply := relayFriendRequestSenderProof{Proof: proof, Roster: current.proof}
	if proof.RosterHead == current.head {
		return reply, verifyRelaySignalIdentity(proof, current, now)
	}
	if current.quarantined || current.profileID != proof.ProfileID || current.proof.Record.ExpiresMS <= now.UnixMilli() {
		return relayFriendRequestSenderProof{}, errRelayRosterDenied
	}
	var previous relayRosterProof
	verifiedAt := address.SenderRosterVerifiedAtMS
	if verifiedAt <= 0 || verifiedAt > now.UnixMilli() || len(address.SenderRoster) > relayRosterProofLimit ||
		json.Unmarshal([]byte(address.SenderRoster), &previous) != nil {
		return relayFriendRequestSenderProof{}, errRelayRosterDenied
	}
	archived, err := verifyRelayRoster(previous)
	if err != nil || previous.Root != current.proof.Root || previous.Record.Revision >= current.proof.Record.Revision ||
		(previous.Record.Revision+1 == current.proof.Record.Revision && current.proof.Record.Predecessor != archived.head) {
		return relayFriendRequestSenderProof{}, errRelayRosterDenied
	}
	if err := verifyRelaySignalIdentity(proof, storedRelayRoster{verifiedRelayRoster: archived}, time.UnixMilli(verifiedAt)); err != nil {
		return relayFriendRequestSenderProof{}, err
	}
	index := slices.IndexFunc(previous.Record.Devices, func(device relayRosterDevice) bool {
		return device.DeviceID == proof.DeviceID
	})
	if index < 0 || !slices.Contains(current.proof.Record.Devices, previous.Record.Devices[index]) {
		return relayFriendRequestSenderProof{}, errRelayRosterDenied
	}
	reply.PreviousRoster = &previous
	reply.VerifiedAtMS = verifiedAt
	return reply, nil
}

// A current recipient device can read sender authentication material only
// for its exact published, addressed request. No broker access is required.
func (mailbox relayDeviceMailbox) friendRequestSender(ctx context.Context, binding [32]byte, credential,
	senderID, requestID string, chain *relayFriendRosterChainRequest, send func(context.Context, relayFriendRequestSenderProof) error) error {
	if mailbox.gate == nil || mailbox.friendRequests == nil || mailbox.signalPreKeys == nil || send == nil ||
		binding == [32]byte{} || !validHexID(senderID, 64) || !validHexID(requestID, 64) {
		return errRelaySessionDenied
	}
	if chain != nil && (chain.KnownRevision <= 0 || chain.KnownRevision > maxRosterNumber ||
		!validHexID(chain.KnownHead, 64) || !validHexID(chain.RosterHead, 64) || chain.KnownHead == chain.RosterHead) {
		return errRelaySessionDenied
	}
	gate := mailbox.gate
	scope := gate.authority.scope
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	var reply relayFriendRequestSenderProof
	var deadline time.Time
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestReceive)
		if err != nil {
			return err
		}
		now := gate.clock()
		address, expires, err := relaypolicy.ReadPublishedFriendRequestAddress(ctx, tx, scope, now,
			relaypolicy.FriendRequestDeliveryTarget{RequesterID: senderID, RequestID: requestID,
				RecipientID: session.Claim.ProfileID, RecipientDeviceID: session.Claim.DeviceID}, session.GrantID)
		if err != nil {
			return err
		}
		var proof relaySignalIdentityProof
		if json.Unmarshal([]byte(address.SenderSignalProof), &proof) != nil ||
			proof.ProfileID != senderID || proof.DeviceID != address.RequesterDeviceID {
			return relaypolicy.ErrFriendRequestJournal
		}
		senderExpiry, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), senderID, address.RequesterGrantID)
		if err != nil {
			return err
		}
		roster, err := loadRelayRoster(ctx, tx, scope, senderID)
		if err != nil {
			return err
		}
		reply, err = resolveFriendRequestSenderProof(proof, address, roster, now)
		if err != nil {
			return err
		}
		if gate.authority.protocol >= 5 {
			head, raw, err := relaypolicy.ReadFriendDecisionCommitment(ctx, tx, scope, senderID, requestID)
			if err != nil || head.Phase != "PENDING" || head.RecipientID != session.Claim.ProfileID ||
				head.CurrentDeviceID != session.Claim.DeviceID || head.RequesterID != senderID {
				return errRelaySessionDenied
			}
			var candidate relayFriendRequestCommitment
			if json.Unmarshal([]byte(raw), &candidate) != nil {
				return errRelaySessionDenied
			}
			commitment, digest, err := verifyRelayFriendRequestCommitment(json.RawMessage(raw), scope,
				senderID, session.Claim.ProfileID, session.Claim.DeviceID, requestID, candidate.ExpiresAtMS)
			if err != nil || commitment.ExpiresAtMS < expires.UnixMilli() ||
				digest != head.HeadDigest || commitment.RequestDigest != head.RequestDigest {
				return errRelaySessionDenied
			}
			reply.RequestCommitment = &commitment
		}
		if chain != nil {
			if roster.head != chain.RosterHead {
				return errRelayRosterDenied
			}
			reply.Chain, err = loadFriendRosterChain(ctx, tx, scope, roster, chain.KnownRevision, chain.KnownHead)
			if err != nil {
				return err
			}
		}
		deadline = time.UnixMilli(min(session.ExpiresMS, expires.UnixMilli(), senderExpiry, roster.proof.Record.ExpiresMS))
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
	})
	if err != nil {
		return err
	}
	handoff, cancel := context.WithTimeout(held, deadline.Sub(gate.clock()))
	defer cancel()
	if err := handoff.Err(); err != nil {
		return err
	}
	if err := send(handoff, reply); err != nil {
		return err
	}
	return handoff.Err()
}
