package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func (mailbox relayDeviceMailbox) temporarySiblingStore() *membershipStore {
	if mailbox.gate == nil || mailbox.gate.runtime == nil {
		return nil
	}
	store := mailbox.gate.runtime.store
	if store == nil || store.temporaryRelayActivation == nil {
		return nil
	}
	return store
}

func (mailbox relayDeviceMailbox) temporarySiblingWitnesses(ctx context.Context, tx *sql.Tx, now time.Time,
	retained, original relayDirectRoutePairParticipant, sibling relayDirectRoutePairDevice, alternate bool,
) (*[3]int64, string, time.Time, error) {
	store := mailbox.temporarySiblingStore()
	if store == nil {
		return nil, "", time.Time{}, nil
	}
	scope := mailbox.gate.authority.scope
	target, err := loadRelayTemporaryEnrollment(ctx, tx, scope, sibling.ProfileID, sibling.DeviceID)
	if err != nil {
		return nil, "", time.Time{}, errRelayDirectRouteDenied
	}
	targetActor := relayDirectRoutePairParticipant{Device: sibling, GrantID: target.GrantID, RosterHead: original.RosterHead}
	var revisions [3]int64
	var deadline time.Time
	seen := make(map[string]bool, len(revisions))
	for i, actor := range [...]relayDirectRoutePairParticipant{retained, original, targetActor} {
		var witness relayTemporaryEnrollment
		var err error
		if alternate && i == 1 {
			// Alternate replacement already verifies the old Paw device's
			// signed roster history, including a possible removal. Its prior
			// enrollment is only used to bound and distinguish the new device.
			witness, err = loadRelayTemporaryEnrollment(ctx, tx, scope, actor.Device.ProfileID, actor.Device.DeviceID)
			room := store.temporaryRelayActivation
			if err != nil || witness.ServerID != room.ServerID || witness.CutoverDigest != room.CutoverDigest ||
				witness.AnchorDigest != room.AnchorDigest || witness.GrantID != actor.GrantID ||
				!validHexID(witness.CommunityProfileID, 64) || !validHexID(witness.CommunityDeviceID, 64) ||
				witness.Revision <= 0 || witness.Revision > relayHostSafeInteger || witness.RecordedMS <= 0 ||
				witness.RecordedMS > now.UnixMilli() || witness.ExpiresMS <= now.UnixMilli() || witness.ExpiresMS > relayHostSafeInteger {
				return nil, "", time.Time{}, errRelayDirectRouteDenied
			}
		} else {
			witness, err = store.requireRelayTemporaryEnrollment(ctx, tx, scope, actor, now)
		}
		if err != nil || seen[witness.CommunityDeviceID] {
			return nil, "", time.Time{}, errRelayDirectRouteDenied
		}
		seen[witness.CommunityDeviceID] = true
		revisions[i] = witness.Revision
		if deadline.IsZero() || time.UnixMilli(witness.ExpiresMS).Before(deadline) {
			deadline = time.UnixMilli(witness.ExpiresMS)
		}
	}
	return &revisions, target.GrantID, deadline, nil
}

func sameSiblingWitnesses(left, right *[3]int64) bool {
	return left == right || left != nil && right != nil && *left == *right
}

func (mailbox relayDeviceMailbox) verifyTemporarySiblingOffer(ctx context.Context, tx *sql.Tx, now time.Time,
	offer relayDirectConsentOffer,
) error {
	if mailbox.temporarySiblingStore() == nil || !strings.HasPrefix(offer.Key.RequestID, relayDirectSiblingOfferPrefix) {
		return nil
	}
	scope := mailbox.gate.authority.scope
	row, sibling, err := readTemporarySiblingCollection(ctx, tx, scope, offer)
	if err != nil {
		return err
	}
	original, anchorEnds, err := mailbox.verifySiblingConsentAnchor(ctx, tx, now, row.AnchorDigest, row.Retained, row.Sibling.DeviceID)
	if err != nil || original.Device.ProfileID != row.Sibling.ProfileID || original.RosterHead != row.SiblingRoster {
		return errRelayDirectRouteDenied
	}
	witnesses, grant, witnessEnds, err := mailbox.temporarySiblingWitnesses(ctx, tx, now, row.Retained, original, row.Sibling, false)
	if err != nil || !sameSiblingWitnesses(row.TemporaryWitnesses, witnesses) || grant != sibling.GrantID ||
		offer.Terms.route.ExpiresAtMS > earlierRelayDeadline(anchorEnds, witnessEnds).UnixMilli() {
		return errRelayDirectRouteDenied
	}
	return nil
}

// The settled collection is durable evidence of identity and the independent
// enrollment revisions when the offer was made. It does not extend its lease.
func readTemporarySiblingCollection(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	offer relayDirectConsentOffer,
) (relaySiblingCollection, relayDirectRoutePairParticipant, error) {
	denied := relaySiblingCollection{}
	noPeer := relayDirectRoutePairParticipant{}
	collections, err := tx.QueryContext(ctx, `SELECT `+relaySiblingCollectionColumns+`
		FROM main.relay_sibling_consent_collections WHERE relay_id=? AND generation_id=? AND json_extract(body,'$.OfferDigest')=?
		LIMIT 2`, scope.RelayID, scope.GenerationID, offer.Digest)
	if err != nil {
		return denied, noPeer, errRelayDirectRouteDenied
	}
	defer collections.Close()
	if !collections.Next() {
		return denied, noPeer, errRelayDirectRouteDenied
	}
	row, err := decodeRelaySiblingCollection(collections)
	if err != nil || collections.Next() || errors.Join(collections.Err(), collections.Close()) != nil ||
		row.Alternate || row.TemporaryWitnesses == nil || offer.Terms.route.ExpiresAtMS != row.ExpiresAtMS {
		return denied, noPeer, errRelayDirectRouteDenied
	}
	if strings.HasPrefix(offer.Key.RequestID, relayDirectReactivationOfferPrefix) {
		if !validHexID(row.ReplacesDigest, 64) || row.ReplacesDigest == offer.Digest ||
			offer.Key.RequestID != relayDirectReactivationOfferPrefix+row.ReplacesDigest ||
			offer.Key.RequesterID != offer.Terms.route.First.Device.ProfileID {
			return denied, noPeer, errRelayDirectRouteDenied
		}
	} else {
		key, err := relaySiblingOfferKey(row.AnchorDigest, row.AttemptID, row.ReplacesDigest, row.Retained.Device, row.Sibling)
		if err != nil || key != offer.Key {
			return denied, noPeer, errRelayDirectRouteDenied
		}
	}
	first, second := offer.Terms.route.First, offer.Terms.route.Second
	if first != row.Retained {
		first, second = second, first
	}
	if first != row.Retained || second.Device != row.Sibling || second.RosterHead != row.SiblingRoster {
		return denied, noPeer, errRelayDirectRouteDenied
	}
	return row, second, nil
}

func (mailbox relayDeviceMailbox) temporarySiblingRosterHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error,
) error {
	if mailbox.temporarySiblingStore() == nil || !mailbox.siblingConsentHTTPEnabled() {
		return errRelayDirectRouteDenied
	}
	return mailbox.directConsentRefreshReadHTTP(ctx, controller, binding, credential, reply,
		func(ctx context.Context, tx *sql.Tx, publisher relayDirectConsentPublisher, now time.Time, actor relayDirectRoutePairParticipant) (any, time.Time, error) {
			scope := publisher.gate.authority.scope
			offer, err := loadRelayDirectConsentOfferByDigest(ctx, tx, scope, request.digest)
			if err != nil || !strings.HasPrefix(offer.Key.RequestID, relayDirectSiblingOfferPrefix) ||
				now.UnixMilli() >= offer.Terms.challengeExpires {
				return nil, time.Time{}, errRelayDirectRouteDenied
			}
			peer := offer.Terms.route.First
			if actor == peer {
				peer = offer.Terms.route.Second
			} else if actor != offer.Terms.route.Second {
				return nil, time.Time{}, errRelayDirectRouteDenied
			}
			if err := mailbox.verifyTemporarySiblingOffer(ctx, tx, now, offer); err != nil {
				return nil, time.Time{}, err
			}
			deadline, err := mailbox.reusableConsentOffer(ctx, tx, now, actor, offer)
			if err != nil || deadline.IsZero() {
				return nil, time.Time{}, errRelayDirectRouteDenied
			}
			roster, err := loadRelayRoster(ctx, tx, scope, peer.Device.ProfileID)
			if err != nil || roster.quarantined || roster.head != peer.RosterHead {
				return nil, time.Time{}, errRelayDirectRouteDenied
			}
			chain, err := friendTargetRosterChain(ctx, tx, scope, roster, request.knownRevision, request.knownHead)
			if err != nil {
				return nil, time.Time{}, errRelayDirectRouteDenied
			}
			return relayDirectConsentRefreshRosterReply{Roster: roster.proof, Chain: chain},
				earlierRelayDeadline(deadline, time.UnixMilli(offer.Terms.challengeExpires)), nil
		})
}

// A refreshed route never outlives its predecessor. Follow the stored
// predecessor IDs in the same authority scope to preserve sibling provenance.
func temporarySiblingLineage(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	offer relayDirectConsentOffer,
) (bool, error) {
	for range 64 {
		id := offer.Key.RequestID
		if strings.HasPrefix(id, relayDirectSiblingOfferPrefix) || strings.HasPrefix(id, relayDirectAlternateOfferPrefix) ||
			strings.HasPrefix(id, relayDirectReactivationOfferPrefix) {
			return true, nil
		}
		previousDigest, refresh := strings.CutPrefix(id, relayDirectRefreshOfferPrefix)
		if !refresh {
			return false, nil
		}
		previous, err := loadRelayDirectConsentOfferByDigest(ctx, tx, scope, previousDigest)
		if err != nil || previous.Terms.pair() != offer.Terms.pair() ||
			previous.Terms.route.ExpiresAtMS < offer.Terms.route.ExpiresAtMS ||
			previous.Terms.route.ExpectedRevisions[0]+1 != offer.Terms.route.ExpectedRevisions[0] ||
			previous.Terms.route.ExpectedRevisions[1]+1 != offer.Terms.route.ExpectedRevisions[1] {
			return false, errRelayDirectRouteDenied
		}
		offer = previous
	}
	return false, errRelayDirectRouteDenied
}

func temporarySiblingRouteDeadline(ctx context.Context, tx *sql.Tx, store *membershipStore, scope relaypolicy.FriendCodeScope,
	offer relayDirectConsentOffer, participants [2]relayDirectRoutePairParticipant, now, deadline time.Time,
) (time.Time, error) {
	if store == nil || store.temporaryRelayActivation == nil {
		return deadline, nil
	}
	sibling, err := temporarySiblingLineage(ctx, tx, scope, offer)
	if err != nil || !sibling {
		return deadline, err
	}
	if strings.HasPrefix(offer.Key.RequestID, relayDirectReactivationOfferPrefix) {
		collection, peer, err := readTemporarySiblingCollection(ctx, tx, scope, offer)
		if err != nil {
			return time.Time{}, err
		}
		witnessDeadline, err := currentTemporarySiblingWitnessDeadline(ctx, tx, store, scope, collection, peer, now)
		if err != nil {
			return time.Time{}, err
		}
		return earlierRelayDeadline(deadline, witnessDeadline), nil
	}
	for _, participant := range participants {
		witness, err := store.requireRelayTemporaryEnrollment(ctx, tx, scope, participant, now)
		if err != nil {
			return time.Time{}, errRelayDirectRouteDenied
		}
		deadline = earlierRelayDeadline(deadline, time.UnixMilli(witness.ExpiresMS))
	}
	return deadline, nil
}
