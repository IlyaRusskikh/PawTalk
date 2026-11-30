package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"net/http"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func relayOwnRosterReadFrame(scope relaypolicy.FriendCodeScope, request relayMailboxHTTPRequest, binding [32]byte) ([]byte, error) {
	return signatureFrame("pawtalk-relay-own-roster-read-v1", scope.RelayID, scope.GenerationID,
		request.grantID, request.profileID, request.deviceID, strconv.FormatInt(request.knownRevision, 10),
		request.knownHead, hex.EncodeToString(binding[:]))
}

// The older head is continuity evidence only. This path creates no session
// and reads only the caller's profile under its exact active grant and key.
func (mailbox relayDeviceMailbox) readOwnRosterHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, reply func(any) error,
) error {
	gate := mailbox.gate
	if !mailbox.ownRosterRead || gate == nil || binding == [32]byte{} || !validHexID(request.profileID, 64) ||
		!validHexID(request.deviceID, 64) || !validHexID(request.knownHead, 64) || request.knownRevision < 1 ||
		request.knownRevision > relayHostSafeInteger || len(request.grantID) == 0 || len(request.grantID) > 128 ||
		len(request.signature) != 86 {
		return errRelayRosterDenied
	}
	signature, err := decodeFixed(request.signature, ed25519.SignatureSize)
	if err != nil {
		return errRelayRosterDenied
	}
	scope := gate.authority.scope
	frame, err := relayOwnRosterReadFrame(scope, request, binding)
	if err != nil {
		return errRelayRosterDenied
	}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	var result relayDirectConsentRefreshRosterReply
	var checkedAt, deadline time.Time
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		checkedAt = gate.clock()
		now := checkedAt.UnixMilli()
		grantExpiry, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now, request.profileID, request.grantID)
		if err != nil {
			return errRelayRosterDenied
		}
		current, err := loadRelayRoster(ctx, tx, scope, request.profileID)
		if err != nil || current.quarantined || current.proof.Record.ExpiresMS <= now {
			return errRelayRosterDenied
		}
		key := relayRosterDeviceKey(current.proof.Record, request.deviceID)
		deviceKey, err := decodeFixed(key, ed25519.PublicKeySize)
		if err != nil || !ed25519.Verify(deviceKey, frame, signature) {
			return errRelayRosterDenied
		}
		chain := []relayRosterProof{}
		if current.head != request.knownHead || current.proof.Record.Revision != request.knownRevision {
			chain, err = loadFriendRosterChain(ctx, tx, scope, current, request.knownRevision, request.knownHead)
			if err != nil {
				return errRelayRosterDenied
			}
			for _, historical := range chain {
				if relayRosterDeviceKey(historical.Record, request.deviceID) != key {
					return errRelayRosterDenied
				}
			}
		}
		result = relayDirectConsentRefreshRosterReply{Roster: current.proof, Chain: chain}
		deadline = time.UnixMilli(min(grantExpiry, current.proof.Record.ExpiresMS))
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
	})
	if err != nil {
		return err
	}
	handoffAt := gate.clock()
	if handoffAt.UnixMilli() < checkedAt.UnixMilli() || !handoffAt.Before(deadline) {
		return errRelayRosterDenied
	}
	handoff, cancel := context.WithTimeout(held, deadline.Sub(handoffAt))
	defer cancel()
	return relayMailboxHandoff(handoff, controller, func() error { return reply(result) })
}
