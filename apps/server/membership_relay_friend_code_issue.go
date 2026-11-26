package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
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
	if binding == [32]byte{} || mailbox.gate == nil || policy == nil || policy.issuance == nil ||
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
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return err
	}
	defer clear(secret[:])
	digest := sha256.Sum256(secret[:])
	issuedAt := gate.clock()
	var expires, handoffUntil time.Time
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestReceive)
		if err != nil {
			return err
		}
		expires, err = relaypolicy.RecordFriendCode(ctx, tx, gate.authority.scope, issuedAt, *policy.issuance,
			relaypolicy.FriendCodeIssue{CodeID: codeID, RecipientID: session.Claim.ProfileID,
				IssuerGrantID: session.GrantID, UseLimit: 1}, digest)
		if err != nil {
			return err
		}
		handoffUntil = earlierRelayDeadline(expires, time.UnixMilli(session.ExpiresMS))
		if now := gate.clock(); now.Before(issuedAt) || !now.Before(handoffUntil) {
			return errRelaySessionDenied
		}
		return nil
	})
	if err != nil {
		return err
	}
	handoff, cancel := context.WithTimeout(held, handoffUntil.Sub(gate.clock()))
	defer cancel()
	if err := handoff.Err(); err != nil {
		return err
	}
	if err := send(handoff, relayIssuedFriendCode{
		FriendCode: base64.RawURLEncoding.EncodeToString(secret[:]), ExpiresAtMS: expires.UnixMilli(),
	}); err != nil {
		return err
	}
	return handoff.Err()
}
