package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// A caller-generated 32-byte bearer makes a lost issuer response retryable
// without retaining plaintext credentials on Relay. It is not a DM grant.
func opaqueFriendBearerDigest(bearer string) ([32]byte, error) {
	if len(bearer) != base64.RawURLEncoding.EncodedLen(32) {
		return [32]byte{}, relaypolicy.ErrOpaqueFriendDenied
	}
	secret, err := base64.RawURLEncoding.Strict().DecodeString(bearer)
	if err != nil || len(secret) != 32 || base64.RawURLEncoding.EncodeToString(secret) != bearer {
		return [32]byte{}, relaypolicy.ErrOpaqueFriendDenied
	}
	var nonzero bool
	for _, value := range secret {
		nonzero = nonzero || value != 0
	}
	digest := sha256.Sum256(secret)
	clear(secret)
	if !nonzero {
		return [32]byte{}, relaypolicy.ErrOpaqueFriendDenied
	}
	return digest, nil
}

// issueOpaqueFriendCapability is inert in stock policy. A future narrow HTTP
// adapter must provide exact request IDs and the caller's TLS-bound credential;
// it must not expose recipient grant IDs or enable ordinary DM operations.
func (mailbox relayDeviceMailbox) issueOpaqueFriendCapability(ctx context.Context, binding [32]byte,
	credential, recipientID, recipientDeviceID, requestID, bearer string, requestedExpiry time.Time) (time.Time, error) {
	if mailbox.gate == nil || !relayPreacceptAuthorityProtocol(mailbox.gate.authority.protocol) || !mailbox.qualifiedOpaqueFriendCapacity() ||
		mailbox.friendRequests == nil || binding == [32]byte{} ||
		!validHexID(recipientID, 64) || !validHexID(recipientDeviceID, 64) || !validHexID(requestID, 64) ||
		!requestedExpiry.Equal(time.UnixMilli(requestedExpiry.UnixMilli())) {
		return time.Time{}, relaypolicy.ErrOpaqueFriendDenied
	}
	digest, err := opaqueFriendBearerDigest(bearer)
	if err != nil {
		return time.Time{}, err
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return time.Time{}, err
	}
	defer release()
	operation, err := randomHex(32)
	if err != nil {
		return time.Time{}, err
	}
	var expiry time.Time
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestSubmit)
		if err != nil || session.Claim.ProfileID == recipientID {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		now := gate.clock()
		basis, err := relaypolicy.ReadOpaqueFriendIssueBasis(ctx, tx, gate.authority.scope, now,
			session.Claim.ProfileID, requestID, recipientID)
		if err != nil || basis.RequesterDeviceID != session.Claim.DeviceID ||
			basis.RequesterGrantID != session.GrantID || basis.RecipientDeviceID != recipientDeviceID {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		for _, party := range [2]struct{ profile, device, head string }{
			{basis.RequesterID, basis.RequesterDeviceID, session.Claim.RosterHead},
			{basis.RecipientID, basis.RecipientDeviceID, ""},
		} {
			roster, err := loadRelayRoster(ctx, tx, gate.authority.scope, party.profile)
			if err != nil || roster.quarantined || roster.proof.Record.ExpiresMS <= now.UnixMilli() ||
				(party.head != "" && roster.head != party.head) {
				return relaypolicy.ErrOpaqueFriendDenied
			}
			found := false
			for _, device := range roster.proof.Record.Devices {
				if device.DeviceID == party.device {
					found = true
					break
				}
			}
			if !found {
				return relaypolicy.ErrOpaqueFriendDenied
			}
			basis.ExpiresAt = earlierRelayDeadline(basis.ExpiresAt, time.UnixMilli(roster.proof.Record.ExpiresMS))
		}
		if !requestedExpiry.After(now) || requestedExpiry.After(basis.ExpiresAt) ||
			requestedExpiry.After(now.Add(mailbox.opaqueFriendLimits.MaxLifetime)) {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		expiry = requestedExpiry
		return relaypolicy.RecordOpaqueFriendPrototypeCapability(ctx, tx, gate.authority.scope, now,
			*mailbox.opaqueFriendLimits, relaypolicy.OpaqueFriendCapability{
				RequestID: requestID,
				SenderID:  basis.RequesterID, SenderDeviceID: basis.RequesterDeviceID,
				SenderGrantID: basis.RequesterGrantID, RecipientID: basis.RecipientID,
				RecipientDeviceID: basis.RecipientDeviceID, RecipientGrantID: basis.RecipientGrantID,
				SecretDigest: digest, ExpiresAt: expiry,
			})
	})
	if err != nil || !expiry.After(gate.clock()) {
		return time.Time{}, relaypolicy.ErrOpaqueFriendDenied
	}
	return expiry, nil
}
