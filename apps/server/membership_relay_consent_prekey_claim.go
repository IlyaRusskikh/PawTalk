package main

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func (mailbox relayDeviceMailbox) consentPreKeyHTTPEnabled() bool {
	return mailbox.siblingConsentHTTPEnabled() && mailbox.directConsent.consentPreKey &&
		mailbox.signalPreKeys != nil && mailbox.signalPreKeys.maxTotal > 0 && mailbox.signalPreKeys.maxPerDevice > 0
}

type relayConsentPreKeyReply struct {
	Proof             *relaySignalPreKeyProof `json:"proof"`
	allocationExpired bool
}

func (mailbox relayDeviceMailbox) claimConsentPreKey(ctx context.Context, request relayMailboxHTTPRequest,
	binding [32]byte, credential string, send func(context.Context, relayConsentPreKeyReply) error,
) error {
	if !mailbox.consentPreKeyHTTPEnabled() || !validHexID(request.digest, 64) || !validHexID(request.attemptID, 64) || send == nil {
		return errRelayDirectRouteDenied
	}
	gate := mailbox.gate
	scope := gate.authority.scope
	publisher := relayDirectConsentPublisher{gate: gate, limits: mailbox.directConsent.limits}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	operation, err := randomHex(32)
	if err != nil {
		return err
	}

	var result relayConsentPreKeyReply
	var deadline time.Time
	started := gate.clock()
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		retained, sessionEnds, err := publisher.resolveDeviceConsentSession(ctx, tx, binding, credential)
		if err != nil {
			return err
		}
		terms, err := mailbox.resolveDirectConsentTerms(ctx, tx, request, retained)
		if err != nil {
			return err
		}
		now := gate.clock()
		status, err := mailbox.readDirectConsentStatus(ctx, tx, now, terms, request.digest, retained)
		if err != nil || !status.Active {
			return errRelayDirectRouteDenied
		}
		peer, collection, err := mailbox.consentPreKeyEndpoints(ctx, tx, now, request.digest, retained, terms)
		if err != nil {
			return err
		}
		if mailbox.temporarySiblingStore() != nil && collection.TemporaryWitnesses != nil {
			offer, err := loadRelayDirectConsentOfferByDigest(ctx, tx, scope, request.digest)
			if err != nil {
				return errRelayDirectRouteDenied
			}
			if strings.HasPrefix(offer.Key.RequestID, relayDirectReactivationOfferPrefix) {
				attempt, err := temporarySiblingPreKeyAttempt(scope, retained.Device, peer.Device, request.digest)
				if err != nil || request.attemptID != attempt {
					return errRelayDirectRouteDenied
				}
			}
		}
		roster, err := loadRelayRoster(ctx, tx, scope, peer.Device.ProfileID)
		if err != nil || roster.head != peer.RosterHead {
			return errRelayDirectRouteDenied
		}
		claim, err := relaypolicy.ClaimConsentSignalPreKeyChecked(ctx, tx, scope, now, relaypolicy.ConsentSignalPreKeyClaim{
			ConsentDigest: request.digest, AttemptID: request.attemptID, ConsentExpiresAtMS: status.ExpiresAtMS,
			RequesterID: retained.Device.ProfileID, RequesterDeviceID: retained.Device.DeviceID,
			RequesterGrantID: retained.GrantID, RequesterRosterHead: retained.RosterHead,
			RecipientID: peer.Device.ProfileID, RecipientDeviceID: peer.Device.DeviceID,
			RecipientGrantID: peer.GrantID, RecipientRosterHead: peer.RosterHead,
		}, gate.checkNewGrantWork(ctx, tx, started))
		if err != nil {
			return err
		}
		result = relayConsentPreKeyReply{allocationExpired: claim.AllocationExpired && mailbox.temporarySiblingStore() != nil &&
			collection.TemporaryWitnesses != nil && !collection.Alternate}
		if claim.Publication.Proof != "" {
			if err := requireRelaySignalIdentitySchema(ctx, tx); err != nil {
				return err
			}
			identity, err := readRelaySignalIdentity(ctx, tx, scope, peer.Device.ProfileID, peer.Device.DeviceID)
			if err != nil || verifyRelaySignalIdentity(identity, roster, now) != nil {
				return errRelayDirectRouteDenied
			}
			published, err := readClaimedRelaySignalPreKey(scope, roster, claim.Publication, now)
			if err != nil || published.SignalPublicKey != identity.SignalPublicKey {
				return errRelayDirectRouteDenied
			}
			result.Proof = &published
		}
		deadline = time.UnixMilli(min(sessionEnds, roster.proof.Record.ExpiresMS, claim.ExpiresAtMS))
		if latest := gate.clock(); latest.Before(now) || !latest.Before(deadline) {
			return errRelayDirectRouteDenied
		}
		if !claim.Inserted {
			return errRelaySignalPreKeyClaimUnchanged
		}
		return chargeRelayNewContact(ctx, retained.Device.ProfileID, retained.Device.DeviceID)
	})
	if err != nil && (!errors.Is(err, errRelaySignalPreKeyClaimUnchanged) || gate.runtime.authorityUncertain) {
		return err
	}
	handoff, cancel := context.WithTimeout(held, deadline.Sub(gate.clock()))
	defer cancel()
	if err := handoff.Err(); err != nil {
		return err
	}
	if err := send(handoff, result); err != nil {
		return err
	}
	return handoff.Err()
}

// A completed collection preserves which device opened the sibling bootstrap.
// The other still-authenticated participant can receive the bootstrap packet
// but may not claim from the retained device through this operation.
func (mailbox relayDeviceMailbox) consentPreKeyEndpoints(ctx context.Context, tx *sql.Tx, now time.Time, digest string,
	retained relayDirectRoutePairParticipant, terms relayDirectConsentTerms,
) (relayDirectRoutePairParticipant, relaySiblingCollection, error) {
	denied := relayDirectRoutePairParticipant{}
	scope := mailbox.gate.authority.scope
	present, err := relayStrictRouteTablePresent(ctx, tx, relaySiblingConsentCollectionTable)
	if err != nil || !present {
		return denied, relaySiblingCollection{}, errRelayDirectRouteDenied
	}
	row, err := decodeRelaySiblingCollection(tx.QueryRowContext(ctx, `SELECT `+relaySiblingCollectionColumns+`
		FROM main.relay_sibling_consent_collections WHERE relay_id=? AND generation_id=?
		AND json_extract(body,'$.OfferDigest')=? AND expires_at_ms>?
		AND (SELECT count(*) FROM main.relay_sibling_consent_collections WHERE relay_id=? AND generation_id=?
			AND json_extract(body,'$.OfferDigest')=?)=1`,
		scope.RelayID, scope.GenerationID, digest, now.UnixMilli(), scope.RelayID, scope.GenerationID, digest))
	if err != nil || row.Retained != retained || row.OfferDigest != digest {
		return denied, relaySiblingCollection{}, errRelayDirectRouteDenied
	}
	first, peer := terms.route.First, terms.route.Second
	if first != retained {
		first, peer = peer, first
	}
	if first != retained || peer.Device != row.Sibling || peer.RosterHead != row.SiblingRoster {
		return denied, relaySiblingCollection{}, errRelayDirectRouteDenied
	}
	return peer, row, nil
}
