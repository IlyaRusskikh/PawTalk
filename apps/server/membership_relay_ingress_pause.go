package main

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

var errRelayIngressPaused = errors.New("Relay ingress paused")

// The qualified launch owner selects this policy for one verified runtime.
// This policy is not loaded from a backup, a client request, or environment input.
type relayIngressPausePolicy struct {
	maxResponseBytes int64
}

func (mailbox relayDeviceMailbox) checkPausedIngress(ctx context.Context, tx *sql.Tx, now time.Time,
	envelope relaypolicy.DeviceEnvelope, routeExpiry time.Time, attachments [][32]byte) error {
	gate := mailbox.gate
	// An accepted packet may be replayed under the existing exact digest,
	// address, attachment-manifest, and grant checks without republishing it.
	prior, err := relaypolicy.ReadDeviceEnvelope(ctx, tx, gate.authority.scope, now, envelope.DeviceEnvelopeAddress)
	if err == nil && prior.Sequence != 0 {
		return nil
	}
	if err != nil && !errors.Is(err, relaypolicy.ErrDeviceEnvelopeUnavailable) {
		return err
	}
	return mailbox.checkBoundedIngressResponse(ctx, tx, now, envelope, routeExpiry, attachments, gate.pausedIngress)
}

func (mailbox relayDeviceMailbox) checkBoundedIngressResponse(ctx context.Context, tx *sql.Tx, now time.Time,
	envelope relaypolicy.DeviceEnvelope, routeExpiry time.Time, attachments [][32]byte, policy *relayIngressPausePolicy) error {
	// Allow one bounded reply to an accepted ordinary DM in this generation.
	// A Relay cannot distinguish receipt contents from any other ciphertext.
	// The exact reverse address and existing immutable envelope key enforce
	// one logical packet; the receiving Client authenticates receipt contents.
	if policy == nil || len(attachments) != 0 || mailbox.ownDeviceRevision != 0 || envelope.ExpiresAt.After(routeExpiry) ||
		int64(len(envelope.Ciphertext)) > policy.maxResponseBytes {
		return errRelayIngressPaused
	}
	scope := mailbox.gate.authority.scope
	reverse := relaypolicy.DeviceEnvelopeAddress{
		DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{SenderID: envelope.RecipientID,
			SenderDeviceID: envelope.RecipientDeviceID, EnvelopeID: envelope.EnvelopeID},
		RecipientID: envelope.SenderID, RecipientDeviceID: envelope.SenderDeviceID,
	}
	if reverse == envelope.DeviceEnvelopeAddress {
		return errRelayIngressPaused
	}
	original, err := relaypolicy.ReadDeviceEnvelope(ctx, tx, scope, now, reverse)
	if err != nil || original.Sequence == 0 || envelope.ExpiresAt.UnixMilli() != original.ExpiresAt.UnixMilli() ||
		original.SenderGrantID != envelope.RecipientGrantID || original.RecipientGrantID != envelope.SenderGrantID {
		return errRelayIngressPaused
	}
	window, err := mailbox.checkRoute(ctx, tx, reverse, now)
	if err != nil || window.SenderGrantID != original.SenderGrantID || window.RecipientGrantID != original.RecipientGrantID ||
		original.ExpiresAt.After(window.ExpiresAt) {
		return errRelayIngressPaused
	}
	revision, err := storedRelayEnvelopeRoute(ctx, tx, scope, reverse.DeviceEnvelopeKey)
	if err != nil || !revision.Valid || revision.Int64 != window.Revision {
		return errRelayIngressPaused
	}
	return nil
}
