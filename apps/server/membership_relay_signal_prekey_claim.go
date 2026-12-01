package main

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

var errRelaySignalPreKeyClaimUnchanged = errors.New("Signal prekey claim did not change")

type relaySignalPreKeyRequest struct {
	RecipientID, RecipientDeviceID, RequestID, FriendCode string
}

func (mailbox relayDeviceMailbox) claimSignalPreKey(ctx context.Context, binding [32]byte, credential string,
	input relaySignalPreKeyRequest, send func(context.Context, *relaySignalPreKeyProof) error) error {
	if mailbox.gate == nil || binding == [32]byte{} || mailbox.signalPreKeys == nil || mailbox.friendRequests == nil ||
		!validHexID(input.RecipientID, 64) || !validHexID(input.RecipientDeviceID, 64) ||
		!validHexID(input.RequestID, 64) || send == nil {
		return errRelaySessionDenied
	}
	gate := mailbox.gate
	scope := gate.authority.scope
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
	var proof *relaySignalPreKeyProof
	var handoffUntil time.Time
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestSubmit)
		if err != nil {
			return err
		}
		if session.Claim.ProfileID == input.RecipientID {
			return errRelaySessionDenied
		}
		roster, err := loadRelayRoster(ctx, tx, scope, input.RecipientID)
		if err != nil {
			return err
		}
		if roster.quarantined || roster.proof.Record.ExpiresMS <= started.UnixMilli() ||
			!slices.ContainsFunc(roster.proof.Record.Devices, func(device relayRosterDevice) bool {
				return device.DeviceID == input.RecipientDeviceID
			}) {
			return errRelaySessionDenied
		}
		present, err := relayStrictRouteTablePresent(ctx, tx, relaypolicy.SignalPreKeyClaimTable)
		if err != nil {
			return err
		}
		if !present {
			return errRelaySessionDenied
		}
		claim, err := relaypolicy.ClaimSignalPreKeyChecked(ctx, tx, scope, started, relaypolicy.SignalPreKeyClaim{
			RequesterID: session.Claim.ProfileID, RequesterDeviceID: session.Claim.DeviceID, RequesterGrantID: session.GrantID,
			RecipientID: input.RecipientID, RecipientDeviceID: input.RecipientDeviceID,
			RecipientRosterHead: roster.head, RequestID: input.RequestID, FriendCode: input.FriendCode,
		}, gate.checkNewGrantWork(ctx, tx, started))
		if err != nil {
			return err
		}
		proof = nil
		if claim.Publication.Proof != "" {
			published, err := readClaimedRelaySignalPreKey(scope, roster, claim.Publication, started)
			if err != nil {
				return err
			}
			proof = &published
		}
		handoffUntil = time.UnixMilli(min(session.ExpiresMS, roster.proof.Record.ExpiresMS, claim.ExpiresAtMS))
		if now := gate.clock(); now.Before(started) || !now.Before(handoffUntil) {
			return errRelaySessionDenied
		}
		if !claim.Inserted {
			return errRelaySignalPreKeyClaimUnchanged
		}
		return chargeRelayNewContact(ctx, session.Claim.ProfileID, session.Claim.DeviceID)
	})
	// An empty pool and an exact retry both stop at planning, with no new
	// checkpoint. No response is authorized after an ambiguous commit.
	if err != nil && (!errors.Is(err, errRelaySignalPreKeyClaimUnchanged) || gate.runtime.authorityUncertain) {
		return err
	}
	handoff, cancel := context.WithTimeout(held, handoffUntil.Sub(gate.clock()))
	defer cancel()
	if err := handoff.Err(); err != nil {
		return err
	}
	if err := send(handoff, proof); err != nil {
		return err
	}
	return handoff.Err()
}

func readClaimedRelaySignalPreKey(scope relaypolicy.FriendCodeScope, roster storedRelayRoster,
	publication relaypolicy.SignalPreKeyPublication, now time.Time,
) (relaySignalPreKeyProof, error) {
	proof, err := readRelaySignalPreKeyProof([]byte(publication.Proof))
	if err != nil {
		return relaySignalPreKeyProof{}, err
	}
	if proof.RelayID != scope.RelayID || proof.GenerationID != scope.GenerationID ||
		proof.ProfileID != publication.ProfileID || proof.DeviceID != publication.DeviceID ||
		proof.ECPreKeyID != publication.ECPreKeyID || proof.PQPreKeyID != publication.PQPreKeyID ||
		proof.ExpiresAtMS != publication.ExpiresAtMS {
		return relaySignalPreKeyProof{}, errRelaySessionDenied
	}
	if err := verifyRelaySignalPreKey(proof, roster, now); err != nil {
		return relaySignalPreKeyProof{}, err
	}
	return proof, nil
}
