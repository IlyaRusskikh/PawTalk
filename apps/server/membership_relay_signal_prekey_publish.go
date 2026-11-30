package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

var errRelaySignalPreKeyAlreadyPublished = errors.New("ordinary Signal prekey already published")

type relaySignalPreKeyPolicy struct {
	maxTotal, maxPerDevice int
}

func (mailbox relayDeviceMailbox) publishSignalPreKey(ctx context.Context, binding [32]byte, credential string,
	proof relaySignalPreKeyProof, send func(context.Context) error) error {
	return mailbox.publishSignalPreKeyForScope(ctx, binding, credential, relayRequestReceive, proof, send)
}

func (mailbox relayDeviceMailbox) publishSignalPreKeyForScope(ctx context.Context, binding [32]byte, credential string,
	required relayRequestScope, proof relaySignalPreKeyProof, send func(context.Context) error) error {
	policy := mailbox.signalPreKeys
	if mailbox.gate == nil || binding == [32]byte{} || policy == nil || send == nil {
		return errRelaySessionDenied
	}
	gate := mailbox.gate
	scope := gate.authority.scope
	if proof.RelayID != scope.RelayID || proof.GenerationID != scope.GenerationID {
		return errRelaySessionDenied
	}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	operation, err := randomHex(32)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(proof)
	if err != nil {
		return err
	}
	var handoffUntil time.Time
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, required)
		if err != nil {
			return err
		}
		if proof.ProfileID != session.Claim.ProfileID || proof.DeviceID != session.Claim.DeviceID ||
			proof.RosterHead != session.Claim.RosterHead {
			return errRelaySessionDenied
		}
		roster, err := loadRelayRoster(ctx, tx, scope, session.Claim.ProfileID)
		if err != nil {
			return err
		}
		now := gate.clock()
		if err := verifyRelaySignalPreKey(proof, roster, now); err != nil {
			return err
		}
		present, err := relayStrictRouteTablePresent(ctx, tx, relaypolicy.SignalPreKeyPublicationTable)
		if err != nil {
			return err
		}
		if !present {
			return errRelaySessionDenied
		}
		inserted, err := relaypolicy.RecordSignalPreKey(ctx, tx, scope, now, relaypolicy.SignalPreKeyPublication{
			ProfileID: proof.ProfileID, DeviceID: proof.DeviceID, RosterHead: proof.RosterHead,
			GrantID: session.GrantID, ECPreKeyID: proof.ECPreKeyID, PQPreKeyID: proof.PQPreKeyID,
			ExpiresAtMS: proof.ExpiresAtMS, Proof: string(encoded),
		}, policy.maxTotal, policy.maxPerDevice)
		if err != nil {
			return err
		}
		handoffUntil = earlierRelayDeadline(time.UnixMilli(session.ExpiresMS), time.UnixMilli(proof.ExpiresAtMS))
		if !gate.clock().Before(handoffUntil) {
			return errRelaySessionDenied
		}
		if !inserted {
			return errRelaySignalPreKeyAlreadyPublished
		}
		return nil
	})
	if err != nil && (!errors.Is(err, errRelaySignalPreKeyAlreadyPublished) || gate.runtime.authorityUncertain) {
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
