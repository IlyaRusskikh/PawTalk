package main

import (
	"context"
	"database/sql"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func (handler *relayMailboxHTTPHandler) preacceptControlHTTPEnabled() bool {
	return handler != nil && handler.preacceptEventsHTTPEnabled() &&
		handler.mailbox.qualifiedOpaqueFriendControlCapacity()
}

// Control pages use the same opaque ledger, per-generation queue budget and
// retained tombstones as early friend events. Host v4 must explicitly budget
// both directions; supplying a bearer or stale limits cannot open this path.
func (mailbox relayDeviceMailbox) qualifiedOpaqueFriendControlCapacity() bool {
	if !mailbox.qualifiedOpaqueFriendCapacity() || mailbox.opaqueFriendLimits == nil {
		return false
	}
	limits := mailbox.opaqueFriendLimits
	return limits.MaxCapabilities >= 2 &&
		limits.MaxCapabilitiesPerRequest >= 2 && limits.MaxCapabilitiesPerRequest <= 64 &&
		limits.MaxRetainedEvents >= 32 && limits.MaxEventsPerCapability >= 16 &&
		limits.MaxEnvelopeBytes >= 3072 &&
		limits.MaxEnvelopeBytes <= limits.MaxReservedBytes/32
}

// The recipient of one already published addressed request may issue a
// reverse-direction capability for encrypted decision control pages only.
// It confers no ordinary DM route; each submission still checks exact Host,
// current grants/rosters, queue capacity, request ID and retained bearer.
func (mailbox relayDeviceMailbox) issueReverseOpaqueFriendControlCapability(ctx context.Context,
	binding [32]byte, credential, requesterID, requesterDeviceID, requestID, bearer string,
	requestedExpiry time.Time) (time.Time, error) {
	if mailbox.gate == nil || !relayPreacceptAuthorityProtocol(mailbox.gate.authority.protocol) ||
		!mailbox.qualifiedOpaqueFriendControlCapacity() || mailbox.friendRequests == nil ||
		binding == [32]byte{} || !validHexID(requesterID, 64) ||
		!validHexID(requesterDeviceID, 64) || !validHexID(requestID, 64) ||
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
		if err != nil || session.Claim.ProfileID == requesterID {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		now := gate.clock()
		basis, err := relaypolicy.ReadOpaqueFriendIssueBasis(ctx, tx, gate.authority.scope, now,
			requesterID, requestID, session.Claim.ProfileID)
		if err != nil || basis.RecipientDeviceID != session.Claim.DeviceID ||
			basis.RecipientGrantID != session.GrantID || basis.RequesterDeviceID != requesterDeviceID {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		for _, party := range [2]struct{ profile, device, head string }{
			{basis.RecipientID, basis.RecipientDeviceID, session.Claim.RosterHead},
			{basis.RequesterID, basis.RequesterDeviceID, ""},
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
				SenderID:  basis.RecipientID, SenderDeviceID: basis.RecipientDeviceID,
				SenderGrantID: basis.RecipientGrantID, RecipientID: basis.RequesterID,
				RecipientDeviceID: basis.RequesterDeviceID, RecipientGrantID: basis.RequesterGrantID,
				SecretDigest: digest, ExpiresAt: expiry,
			})
	})
	if err != nil || !expiry.After(gate.clock()) {
		return time.Time{}, relaypolicy.ErrOpaqueFriendDenied
	}
	return expiry, nil
}

func (mailbox relayDeviceMailbox) issueOpaqueFriendControlCapabilityHTTP(ctx context.Context,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error) error {
	if request.op != "issueOpaqueFriendControlCapability" ||
		!mailbox.qualifiedOpaqueFriendControlCapacity() || request.expiresAtMS <= 0 ||
		request.expiresAtMS > relayHostSafeInteger || reply == nil {
		return relaypolicy.ErrOpaqueFriendDenied
	}
	expiry, err := mailbox.issueReverseOpaqueFriendControlCapability(ctx, binding, credential,
		request.recipientID, request.recipientDeviceID, request.requestID,
		request.opaqueBearer, time.UnixMilli(request.expiresAtMS))
	if err != nil {
		return err
	}
	return reply(struct {
		ExpiresAtMS int64 `json:"expiresAtMs"`
	}{ExpiresAtMS: expiry.UnixMilli()})
}
