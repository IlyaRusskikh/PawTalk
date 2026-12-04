package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayTemporaryOwnDeviceConsentReply struct {
	Status string `json:"status"`
}

func readTemporaryOwnDeviceActorKey(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	actor relayDirectRoutePairParticipant,
) (ed25519.PublicKey, error) {
	roster, err := loadRelayRoster(ctx, tx, scope, actor.Device.ProfileID)
	if err != nil || roster.quarantined || roster.head != actor.RosterHead {
		return nil, errRelayDirectRouteDenied
	}
	return decodeFixed(relayRosterDeviceKey(roster.proof.Record, actor.Device.DeviceID), ed25519.PublicKeySize)
}

func (handler *relayMailboxHTTPHandler) handleTemporaryOwnDeviceConsentHTTP(ctx context.Context,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error,
) error {
	gate := handler.mailbox.gate
	state := handler.temporaryOwnDeviceConsents
	if state == nil || !handler.temporaryEnrollment || handler.storageClass != "volatile" || gate == nil ||
		gate.runtime == nil || gate.runtime.store == nil || gate.runtime.store.temporaryRelayActivation == nil ||
		!validHexID(request.peerDeviceID, 64) {
		return errRelayDirectRouteDenied
	}
	scope := gate.authority.scope
	store := gate.runtime.store
	authenticate := relayDirectConsentPublisher{gate: gate}.deviceSessionActor(binding, credential)
	read := func(work func(context.Context, *sql.Tx, relayDirectRoutePairParticipant, time.Time) error) error {
		held, observation, release, err := gate.holdCurrent(ctx)
		if err != nil {
			return err
		}
		defer release()
		return gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
			if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
				return err
			}
			actor, err := authenticate(ctx, tx)
			if err != nil || actor.Device.DeviceID == request.peerDeviceID {
				return errRelayDirectRouteDenied
			}
			return work(ctx, tx, actor, gate.clock())
		})
	}
	if request.op == "prepareTemporaryOwnDeviceConsent" {
		var terms temporaryOwnDeviceConsentOffer
		var at time.Time
		if err := read(func(ctx context.Context, tx *sql.Tx, actor relayDirectRoutePairParticipant, now time.Time) error {
			var err error
			at = now
			terms, err = readTemporaryOwnDeviceConsentTerms(ctx, tx, store, scope, actor, request.peerDeviceID, now)
			return err
		}); err != nil {
			return err
		}
		offer, err := state.prepare(terms, at)
		if err != nil {
			return err
		}
		return reply(offer)
	}

	var actor relayDirectRoutePairParticipant
	var at time.Time
	if err := read(func(_ context.Context, _ *sql.Tx, current relayDirectRoutePairParticipant, now time.Time) error {
		actor, at = current, now
		return nil
	}); err != nil {
		return err
	}
	if request.op == "revokeTemporaryOwnDeviceConsent" {
		if !validHexID(request.requestID, 64) {
			return errRelayDirectRouteDenied
		}
		err := state.revoke(actor.Device.ProfileID, actor.Device.DeviceID, request.peerDeviceID, request.digest, at, func(pending bool) error {
			operation, err := relayDirectConsentDigest("pawtalk-temporary-own-device-revoke-v1", scope.RelayID,
				scope.GenerationID, actor.Device.DeviceID, request.digest, request.requestID)
			if err != nil {
				return err
			}
			_, err = gate.change(ctx, operation, func(ctx context.Context, tx *sql.Tx) error {
				current, err := authenticate(ctx, tx)
				if err != nil || current != actor {
					return errRelayDirectRouteDenied
				}
				return revokeTemporaryOwnDevicePermissions(ctx, tx, store, scope, current, request.peerDeviceID, request.digest, pending, gate.clock())
			})
			if errors.Is(err, errRelayDirectConsentUnchanged) {
				return nil
			}
			return err
		})
		if err != nil {
			return err
		}
		return reply(relayTemporaryOwnDeviceConsentReply{Status: "revoked"})
	}
	if request.op != "confirmTemporaryOwnDeviceConsent" {
		return errRelayDirectRouteDenied
	}
	active, err := state.confirm(actor.Device.ProfileID, actor.Device.DeviceID, request.peerDeviceID, request.digest,
		request.signature, at, func(offer temporaryOwnDeviceConsentOffer) (ed25519.PublicKey, error) {
			var publicKey ed25519.PublicKey
			err := read(func(ctx context.Context, tx *sql.Tx, current relayDirectRoutePairParticipant, now time.Time) error {
				terms, err := readTemporaryOwnDeviceConsentTerms(ctx, tx, store, scope, current, request.peerDeviceID, now)
				if err != nil || current != actor || !sameTemporaryOwnDeviceTerms(offer, terms) ||
					now.Before(at) || now.UnixMilli() >= offer.ChallengeExpiresAtMS {
					return errRelayDirectRouteDenied
				}
				publicKey, err = readTemporaryOwnDeviceActorKey(ctx, tx, scope, current)
				return err
			})
			return publicKey, err
		}, func(offer temporaryOwnDeviceConsentOffer) error {
			_, err := gate.change(ctx, offer.Digest, func(ctx context.Context, tx *sql.Tx) error {
				current, err := authenticate(ctx, tx)
				now := gate.clock()
				if err != nil || current != actor || now.Before(at) {
					return errRelayDirectRouteDenied
				}
				return activateTemporaryOwnDevicePermissions(ctx, tx, store, scope, current, request.peerDeviceID, offer, now)
			})
			return err
		})
	if err != nil {
		// If the second device's reply was lost, acknowledge the exact
		// committed request and signature without publishing again.
		if !errors.Is(err, errRelayDirectRouteDenied) {
			return err
		}
		if err := read(func(ctx context.Context, tx *sql.Tx, current relayDirectRoutePairParticipant, now time.Time) error {
			if current != actor {
				return errRelayDirectRouteDenied
			}
			key, index, ok := temporaryOwnDeviceConsentKey(actor.Device.ProfileID, actor.Device.DeviceID, request.peerDeviceID)
			approval, err := readTemporaryOwnDeviceApproval(ctx, tx, scope, key)
			if !ok || err != nil || approval.digest != request.digest || approval.revoked {
				return errRelayDirectRouteDenied
			}
			permissions, err := readTemporaryOwnDevicePermissions(ctx, tx, scope, key)
			if err != nil || permissions[index].GrantID != actor.GrantID || permissions[index].RosterHead != actor.RosterHead {
				return errRelayDirectRouteDenied
			}
			if _, err := relayTemporaryOwnDeviceRoster(ctx, tx, store, scope, permissions[index], now); err != nil {
				return err
			}
			publicKey, err := readTemporaryOwnDeviceActorKey(ctx, tx, scope, actor)
			frame, frameErr := temporaryOwnDeviceConsentFrame(request.digest, actor.Device.DeviceID)
			signature, signatureErr := decodeFixed(request.signature, ed25519.SignatureSize)
			if err != nil || frameErr != nil || signatureErr != nil || !ed25519.Verify(publicKey, frame, signature) {
				return errRelayDirectRouteDenied
			}
			return nil
		}); err != nil {
			return err
		}
		active = true
	}
	status := "waiting"
	if active {
		status = "active"
	}
	return reply(relayTemporaryOwnDeviceConsentReply{Status: status})
}
