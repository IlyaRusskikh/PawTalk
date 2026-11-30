package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"net/http"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relaySignalIdentityDomain = "pawtalk-friends-signal-identity-proof-v1"

type relaySignalIdentityProof struct {
	Version         int    `json:"version"`
	ProfileID       string `json:"profileId"`
	DeviceID        string `json:"deviceId"`
	RosterHead      string `json:"rosterHead"`
	SignalPublicKey string `json:"signalPublicKey"`
	Signature       string `json:"signature"`
}

func verifyRelaySignalIdentity(proof relaySignalIdentityProof, roster storedRelayRoster, now time.Time) error {
	if proof.Version != 1 || roster.quarantined || proof.ProfileID != roster.profileID ||
		proof.RosterHead != roster.head || roster.proof.Record.ExpiresMS <= now.UnixMilli() ||
		len(proof.SignalPublicKey) != 44 || len(proof.Signature) != 86 {
		return errRelayDirectRouteDenied
	}
	serialized, err := decodeFixed(proof.SignalPublicKey, 33)
	if err != nil || serialized[0] != 0x05 {
		return errRelayDirectRouteDenied
	}
	frame, err := signatureFrame(relaySignalIdentityDomain, "1", proof.ProfileID, proof.DeviceID,
		proof.RosterHead, proof.SignalPublicKey)
	if err != nil {
		return err
	}
	for _, device := range roster.proof.Record.Devices {
		if device.DeviceID != proof.DeviceID {
			continue
		}
		key, err := decodeFixed(device.DeviceKey, ed25519.PublicKeySize)
		if err != nil {
			return errRelayDirectRouteDenied
		}
		_, err = signedRelayRosterDigest(key, frame, proof.Signature)
		return err
	}
	return errRelayDirectRouteDenied
}

// The additive schema is provisioned by relaypolicy.EnsureSchema. Ordinary
// requests against a previous, unprepared volume must not create tables.
func requireRelaySignalIdentitySchema(ctx context.Context, tx *sql.Tx) error {
	var prepared bool
	err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM pragma_table_list
		 WHERE schema='main' AND name='relay_signal_identities' AND type='table' AND strict=1)`).Scan(&prepared)
	if err != nil {
		return err
	}
	if !prepared {
		return errRelayDirectRouteDenied
	}
	return nil
}

// Only an authenticated sending device may publish for itself. Superseded
// roster heads are removed so churn cannot grow proof history per profile.
func (mailbox relayDeviceMailbox) publishSignalIdentity(ctx context.Context, binding [32]byte, credential, rosterHead, publicKey, signature string) error {
	return mailbox.publishSignalIdentityForScope(ctx, binding, credential, relayDirectSend, rosterHead, publicKey, signature)
}

func (mailbox relayDeviceMailbox) publishSignalIdentityForScope(ctx context.Context, binding [32]byte, credential string,
	required relayRequestScope, rosterHead, publicKey, signature string) error {
	if mailbox.gate == nil || binding == [32]byte{} {
		return errRelayDirectRouteDenied
	}
	gate := mailbox.gate
	scope := gate.authority.scope
	return gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, required)
		if err != nil {
			return err
		}
		if session.Claim.RosterHead != rosterHead {
			return errRelayDirectRouteDenied
		}
		roster, err := loadRelayRoster(ctx, tx, scope, session.Claim.ProfileID)
		if err != nil {
			return err
		}
		proof := relaySignalIdentityProof{1, session.Claim.ProfileID, session.Claim.DeviceID, rosterHead, publicKey, signature}
		if err := verifyRelaySignalIdentity(proof, roster, gate.clock()); err != nil {
			return err
		}
		if err := requireRelaySignalIdentitySchema(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM main.relay_signal_identities
			WHERE relay_id=? AND generation_id=? AND profile_id=? AND roster_head<>?`,
			scope.RelayID, scope.GenerationID, proof.ProfileID, proof.RosterHead); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO main.relay_signal_identities
			(relay_id, generation_id, profile_id, device_id, roster_head, signal_public_key, signature)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (relay_id, generation_id, profile_id, device_id) DO NOTHING`,
			scope.RelayID, scope.GenerationID, proof.ProfileID, proof.DeviceID, proof.RosterHead, proof.SignalPublicKey, proof.Signature); err != nil {
			return err
		}
		stored, err := readRelaySignalIdentity(ctx, tx, scope, proof.ProfileID, proof.DeviceID)
		if err != nil {
			return err
		}
		if stored != proof || time.UnixMilli(session.ExpiresMS).Compare(gate.clock()) <= 0 ||
			time.UnixMilli(roster.proof.Record.ExpiresMS).Compare(gate.clock()) <= 0 {
			return errRelayDirectRouteDenied
		}
		return nil
	})
}

func readRelaySignalIdentity(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	profileID, deviceID string) (relaySignalIdentityProof, error) {
	proof := relaySignalIdentityProof{Version: 1, ProfileID: profileID, DeviceID: deviceID}
	err := tx.QueryRowContext(ctx, `
		SELECT roster_head, signal_public_key, signature FROM main.relay_signal_identities
		WHERE relay_id=? AND generation_id=? AND profile_id=? AND device_id=?`,
		scope.RelayID, scope.GenerationID, profileID, deviceID).
		Scan(&proof.RosterHead, &proof.SignalPublicKey, &proof.Signature)
	return proof, err
}

func (mailbox relayDeviceMailbox) consentSignalIdentityHTTPEnabled() bool {
	return mailbox.directConsentHTTPEnabled() && mailbox.authorize != nil && mailbox.directConsent.signalIdentity
}

// The current consent names the only possible peer. An authenticated session
// does not by itself authorize discovering any device key on the Relay.
func (mailbox relayDeviceMailbox) consentSignalIdentityHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error,
) error {
	if !mailbox.consentSignalIdentityHTTPEnabled() || !validHexID(request.digest, 64) {
		return errRelayDirectRouteDenied
	}
	gate := mailbox.gate
	publisher := relayDirectConsentPublisher{gate: gate, limits: mailbox.directConsent.limits}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()

	var proof relaySignalIdentityProof
	var deadline time.Time
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		actor, sessionEnds, err := publisher.resolveDeviceConsentSession(ctx, tx, binding, credential)
		if err != nil {
			return err
		}
		terms, err := mailbox.resolveDirectConsentTerms(ctx, tx, request, actor)
		if err != nil {
			return err
		}
		now := gate.clock()
		status, err := mailbox.readDirectConsentStatus(ctx, tx, now, terms, request.digest, actor)
		if err != nil || !status.Active {
			return errRelayDirectRouteDenied
		}
		peer := terms.route.Second
		if actor == peer {
			peer = terms.route.First
		}
		roster, err := loadRelayRoster(ctx, tx, gate.authority.scope, peer.Device.ProfileID)
		if err != nil || roster.head != peer.RosterHead {
			return errRelayDirectRouteDenied
		}
		if err := requireRelaySignalIdentitySchema(ctx, tx); err != nil {
			return err
		}
		proof, err = readRelaySignalIdentity(ctx, tx, gate.authority.scope, peer.Device.ProfileID, peer.Device.DeviceID)
		if err != nil || verifyRelaySignalIdentity(proof, roster, now) != nil {
			return errRelayDirectRouteDenied
		}
		deadline = earlierRelayDeadline(time.UnixMilli(sessionEnds),
			earlierRelayDeadline(time.UnixMilli(status.ExpiresAtMS), time.UnixMilli(roster.proof.Record.ExpiresMS)))
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
	})
	if err != nil {
		return err
	}
	remaining := deadline.Sub(gate.clock())
	if remaining <= 0 {
		return errRelayDirectRouteDenied
	}
	handoff, cancel := context.WithTimeout(held, remaining)
	defer cancel()
	return relayMailboxHandoff(handoff, controller, func() error {
		return reply(struct {
			Proof relaySignalIdentityProof `json:"proof"`
		}{proof})
	})
}

// Only the authenticated receiver of an exact pending envelope can read the
// current proof. The namespace has no profile or device listing operation.
func (mailbox relayDeviceMailbox) dispatchSignalIdentity(ctx context.Context, binding [32]byte, credential string,
	key relaypolicy.DeviceEnvelopeKey, send func(context.Context, relaySignalIdentityProof) error) error {
	if binding == [32]byte{} || mailbox.gate == nil || mailbox.authorize == nil || send == nil {
		return errRelayDirectRouteDenied
	}
	gate := mailbox.gate
	scope := gate.authority.scope
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	var proof relaySignalIdentityProof
	var deadline time.Time
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		record, window, err := mailbox.checkDispatch(ctx, tx, binding, credential, key)
		if err != nil {
			return err
		}
		if record.Sequence == 0 {
			return errRelayDirectRouteDenied
		}
		var released bool
		if err := tx.QueryRowContext(ctx, `
			SELECT EXISTS (SELECT 1 FROM main.relay_device_mailbox_released
			  WHERE relay_id=? AND generation_id=? AND sender_id=? AND sender_device_id=? AND envelope_id=?)`,
			scope.RelayID, scope.GenerationID, key.SenderID, key.SenderDeviceID, key.EnvelopeID).Scan(&released); err != nil {
			return err
		}
		if released {
			return errRelayDirectRouteDenied
		}
		roster, err := loadRelayRoster(ctx, tx, scope, key.SenderID)
		if err != nil {
			return err
		}
		if err := requireRelaySignalIdentitySchema(ctx, tx); err != nil {
			return err
		}
		proof, err = readRelaySignalIdentity(ctx, tx, scope, key.SenderID, key.SenderDeviceID)
		if err != nil {
			return err
		}
		if err := verifyRelaySignalIdentity(proof, roster, gate.clock()); err != nil {
			return err
		}
		deadline = earlierRelayDeadline(record.ExpiresAt, earlierRelayDeadline(window, time.UnixMilli(roster.proof.Record.ExpiresMS)))
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
	})
	if err != nil {
		return err
	}
	handoff, cancel := context.WithTimeout(held, deadline.Sub(gate.clock()))
	defer cancel()
	if err := handoff.Err(); err != nil {
		return err
	}
	if err := send(handoff, proof); err != nil {
		return err
	}
	return handoff.Err()
}
