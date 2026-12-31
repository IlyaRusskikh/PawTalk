package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

var errRelayFriendRequestAlreadyReserved = errors.New("friend request already reserved")

type relayFriendRequestPolicy struct {
	issuance    *relaypolicy.FriendCodeLimits
	limits      relaypolicy.FriendRequestQueueLimits
	maxTTL      time.Duration
	resolutions bool
}

func (policy *relayFriendRequestPolicy) requestDeadline(now time.Time) time.Time {
	return now.Add(min(policy.maxTTL, relaypolicy.MaxFriendRequestLifetime))
}

type relayFriendRequestSubmission struct {
	RecipientID, RecipientDeviceID, RequestID, FriendCode string
	RosterHead, SignalPublicKey, Signature                string
	RequestCommitment                                     json.RawMessage
	ExpiresAt                                             time.Time
	Ciphertext                                            []byte
}

type relayFriendRequestAccepted struct {
	Sequence  uint64
	ExpiresAt time.Time
}

// submitFriendRequest uses only the targeted request capability. This creates
// neither a direct route nor a conversation grant. Code use and reservation
// commit before any broker I/O, under the room authority fence.
func (mailbox relayDeviceMailbox) submitFriendRequest(ctx context.Context, binding [32]byte, credential string,
	input relayFriendRequestSubmission) (relayFriendRequestAccepted, error) {
	policy := mailbox.friendRequests
	if binding == [32]byte{} || mailbox.gate == nil || mailbox.broker == nil || policy == nil ||
		policy.maxTTL <= 0 || !validHexID(input.RecipientID, 64) || !validHexID(input.RequestID, 64) {
		return relayFriendRequestAccepted{}, errRelaySessionDenied
	}
	addressed := input.RecipientDeviceID != ""
	if addressed != (mailbox.signalPreKeys != nil) || (addressed && !validHexID(input.RecipientDeviceID, 64)) {
		return relayFriendRequestAccepted{}, errRelaySessionDenied
	}
	decisionHead := mailbox.gate.authority.protocol >= 5
	if (decisionHead && addressed) != (len(input.RequestCommitment) != 0) {
		return relayFriendRequestAccepted{}, errRelaySessionDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return relayFriendRequestAccepted{}, err
	}
	defer release()
	var envelope relaypolicy.FriendRequestEnvelope
	var admitted relaypolicy.FriendRequestAdmission
	var publishUntil time.Time
	started := gate.clock()
	if mailbox.qualifiedCapacity == nil && input.ExpiresAt.After(policy.requestDeadline(started)) {
		return relayFriendRequestAccepted{}, relaypolicy.ErrFriendCodeUnavailable
	}
	operation, err := randomHex(32)
	if err != nil {
		return relayFriendRequestAccepted{}, err
	}
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestSubmit)
		if err != nil {
			return err
		}
		now := gate.clock()
		if now.UnixMilli() < started.UnixMilli() || !input.ExpiresAt.After(now) {
			return relaypolicy.ErrFriendCodeUnavailable
		}
		var pendingDecision relaypolicy.FriendDecisionHead
		if decisionHead {
			commitment, commitmentDigest, err := verifyRelayFriendRequestCommitment(input.RequestCommitment,
				gate.authority.scope, session.Claim.ProfileID, input.RecipientID, input.RecipientDeviceID,
				input.RequestID, input.ExpiresAt.UnixMilli())
			if err != nil {
				return err
			}
			pendingDecision = relaypolicy.FriendDecisionHead{RequesterID: session.Claim.ProfileID,
				RequestID: input.RequestID, RequestDigest: commitment.RequestDigest,
				RecipientID: input.RecipientID, CurrentDeviceID: input.RecipientDeviceID,
				Epoch: 0, HeadDigest: commitmentDigest, Phase: "PENDING"}
		}
		var recipientHead string
		var rosterUntil time.Time
		var senderProof, senderRoster string
		if addressed {
			roster, err := loadRelayRoster(ctx, tx, gate.authority.scope, input.RecipientID)
			if err != nil {
				return err
			}
			if roster.quarantined || roster.proof.Record.ExpiresMS <= now.UnixMilli() ||
				!slices.ContainsFunc(roster.proof.Record.Devices, func(device relayRosterDevice) bool {
					return device.DeviceID == input.RecipientDeviceID
				}) {
				return errRelaySessionDenied
			}
			recipientHead = roster.head
			sender, err := loadRelayRoster(ctx, tx, gate.authority.scope, session.Claim.ProfileID)
			if err != nil {
				return err
			}
			if input.RosterHead != session.Claim.RosterHead {
				return errRelaySessionDenied
			}
			proof := relaySignalIdentityProof{Version: 1, ProfileID: session.Claim.ProfileID, DeviceID: session.Claim.DeviceID,
				RosterHead: input.RosterHead, SignalPublicKey: input.SignalPublicKey, Signature: input.Signature}
			if err := verifyRelaySignalIdentity(proof, sender, now); err != nil {
				return err
			}
			encodedRoster, err := json.Marshal(sender.proof)
			if err != nil {
				return err
			}
			senderRoster = string(encodedRoster)
			encoded, err := json.Marshal(proof)
			if err != nil {
				return err
			}
			senderProof = string(encoded)
			rosterUntil = time.UnixMilli(min(roster.proof.Record.ExpiresMS, sender.proof.Record.ExpiresMS))
		}
		envelope = relaypolicy.FriendRequestEnvelope{RequesterID: session.Claim.ProfileID,
			RequesterDeviceID: session.Claim.DeviceID, RequesterGrantID: session.GrantID,
			RequirePreKeyClaim: mailbox.signalPreKeys != nil, RecipientRosterHead: recipientHead,
			RecipientID: input.RecipientID, RecipientDeviceID: input.RecipientDeviceID,
			RequestID: input.RequestID, SenderSignalProof: senderProof,
			QueueExpiresAt: input.ExpiresAt, Ciphertext: input.Ciphertext}
		if addressed {
			// Keep the capture time fixed across the Manager plan and commit.
			// The live checks above still run at both stages.
			envelope.SenderRoster = senderRoster
			envelope.SenderRosterVerifiedAtMS = started.UnixMilli()
		}
		checkNew := relayCapacityCheckNewQueued(ctx, tx, gate.authority.scope, mailbox.qualifiedCapacity,
			int64(len(input.Ciphertext)), relaypolicy.ErrFriendRequestQueueFull, gate.checkNewGrantWork(ctx, tx, started))
		admitted, err = relaypolicy.ReserveFriendRequestChecked(ctx, tx, gate.authority.scope, now,
			input.FriendCode, policy.limits, envelope, checkNew)
		if gate.pausedIngress != nil && (err != nil || !admitted.Duplicate) {
			return errRelayIngressPaused
		}
		if err != nil {
			return err
		}
		if !admitted.Duplicate && input.ExpiresAt.After(policy.requestDeadline(started)) {
			return relaypolicy.ErrFriendCodeUnavailable
		}
		if admitted.ExpiresAt.After(input.ExpiresAt) {
			return relaypolicy.ErrFriendRequestConflict
		}
		publishUntil = earlierRelayDeadline(time.UnixMilli(session.ExpiresMS), admitted.ExpiresAt)
		if !rosterUntil.IsZero() {
			publishUntil = earlierRelayDeadline(publishUntil, rosterUntil)
		}
		if !gate.clock().Before(publishUntil) || !gate.runtime.matchesHostObservation(gate.project, observation.head, observation) {
			return errRelaySessionDenied
		}
		if admitted.Duplicate {
			if decisionHead {
				_, stored, err := relaypolicy.ReadFriendDecisionCommitment(ctx, tx, gate.authority.scope,
					session.Claim.ProfileID, input.RequestID)
				if err != nil {
					return err
				}
				var candidate relayFriendRequestCommitment
				if json.Unmarshal([]byte(stored), &candidate) != nil {
					return errRelaySessionDenied
				}
				_, storedDigest, err := verifyRelayFriendRequestCommitment(json.RawMessage(stored),
					gate.authority.scope, session.Claim.ProfileID, input.RecipientID, input.RecipientDeviceID,
					input.RequestID, candidate.ExpiresAtMS)
				if err != nil || storedDigest != pendingDecision.HeadDigest {
					return errRelaySessionDenied
				}
			}
			// plan rolls back and does not request another host transition.
			return errRelayFriendRequestAlreadyReserved
		}
		if decisionHead {
			if err := relaypolicy.InsertFriendDecisionPending(ctx, tx, gate.authority.scope, pendingDecision,
				string(input.RequestCommitment)); err != nil {
				return err
			}
		}
		if err := chargeRelayNewContact(ctx, session.Claim.ProfileID, session.Claim.DeviceID); err != nil {
			return err
		}
		if addressed && mailbox.directConsentIssueHTTPEnabled() {
			return recordRelayDirectConsentContact(ctx, tx, gate.authority.scope, envelope)
		}
		return nil
	})
	if err != nil && (!errors.Is(err, errRelayFriendRequestAlreadyReserved) || gate.runtime.authorityUncertain) {
		return relayFriendRequestAccepted{}, err
	}
	publish, cancel := context.WithTimeout(held, publishUntil.Sub(gate.clock()))
	defer cancel()
	sequence, err := relaypolicy.PublishReservedFriendRequest(publish, gate.authority.db,
		mailbox.broker, gate.authority.scope, gate.clock, envelope)
	if err != nil {
		return relayFriendRequestAccepted{}, err
	}
	if err := publish.Err(); err != nil {
		return relayFriendRequestAccepted{}, err
	}
	return relayFriendRequestAccepted{Sequence: sequence, ExpiresAt: admitted.ExpiresAt}, nil
}
