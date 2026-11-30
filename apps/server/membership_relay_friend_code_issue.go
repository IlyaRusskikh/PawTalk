package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayIssuedFriendCode struct {
	FriendCode  string `json:"friendCode"`
	ExpiresAtMS int64  `json:"expiresAtMs"`
}

func (mailbox relayDeviceMailbox) issueFriendCode(ctx context.Context, binding [32]byte, credential, codeID string,
	send func(context.Context, relayIssuedFriendCode) error) error {
	policy := mailbox.friendRequests
	if policy == nil || policy.issuance == nil || send == nil {
		return errRelaySessionDenied
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return err
	}
	defer clear(secret[:])
	digest := sha256.Sum256(secret[:])
	var expires time.Time
	return mailbox.changeFriendCode(ctx, binding, credential, codeID,
		func(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, now time.Time,
			session relayResolvedSession) (time.Time, error) {
			if mailbox.gate.pausedIngress != nil {
				return time.Time{}, errRelayIngressPaused
			}
			var err error
			expires, err = relaypolicy.RecordFriendCode(ctx, tx, scope, now, *policy.issuance,
				relaypolicy.FriendCodeIssue{CodeID: codeID, RecipientID: session.Claim.ProfileID,
					IssuerGrantID: session.GrantID, UseLimit: 1}, digest)
			return expires, err
		}, func(handoff context.Context) error {
			return send(handoff, relayIssuedFriendCode{
				FriendCode: base64.RawURLEncoding.EncodeToString(secret[:]), ExpiresAtMS: expires.UnixMilli(),
			})
		})
}

var errRelayFriendCodeAlreadyRevoked = errors.New("friend code already revoked")

func (mailbox relayDeviceMailbox) revokeFriendCode(ctx context.Context, binding [32]byte, credential, codeID string,
	send func(context.Context) error) error {
	return mailbox.changeFriendCode(ctx, binding, credential, codeID,
		func(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, now time.Time,
			session relayResolvedSession) (time.Time, error) {
			changed, err := relaypolicy.RevokeFriendCode(ctx, tx, scope, now, session.Claim.ProfileID, session.GrantID, codeID)
			if err == nil && !changed {
				err = errRelayFriendCodeAlreadyRevoked
			}
			return time.Time{}, err
		}, send)
}

func (mailbox relayDeviceMailbox) changeFriendCode(ctx context.Context, binding [32]byte, credential, codeID string,
	mutate func(context.Context, *sql.Tx, relaypolicy.FriendCodeScope, time.Time, relayResolvedSession) (time.Time, error),
	send func(context.Context) error) error {
	if binding == [32]byte{} || mailbox.gate == nil || mailbox.friendRequests == nil ||
		!validHexID(codeID, 64) || send == nil {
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
	started := gate.clock()
	var handoffUntil time.Time
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestReceive)
		if err != nil {
			return err
		}
		until, err := mutate(ctx, tx, gate.authority.scope, started, session)
		if err != nil && !errors.Is(err, errRelayFriendCodeAlreadyRevoked) {
			return err
		}
		handoffUntil = time.UnixMilli(session.ExpiresMS)
		if !until.IsZero() {
			handoffUntil = earlierRelayDeadline(handoffUntil, until)
		}
		if now := gate.clock(); now.Before(started) || !now.Before(handoffUntil) {
			return errRelaySessionDenied
		}
		return err
	})
	// An exact repeated revocation can be answered from a verified plan
	// before PREPARE. An ambiguous commit always leaves the runtime closed.
	if err != nil && (!errors.Is(err, errRelayFriendCodeAlreadyRevoked) || gate.runtime.authorityUncertain) {
		return err
	}
	handoff, cancel := context.WithTimeout(held, handoffUntil.Sub(gate.clock()))
	defer cancel()
	if err := handoff.Err(); err != nil {
		return err
	}
	if err := send(handoff); err != nil {
		return err
	}
	return handoff.Err()
}
