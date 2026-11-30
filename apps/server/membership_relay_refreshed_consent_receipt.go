package main

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func (mailbox relayDeviceMailbox) refreshedConsentReceiptHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error,
) error {
	if request.op != "getRefreshedConsentReceipt" || !mailbox.directConsentIssueHTTPEnabled() || !mailbox.consentReceiptHTTPEnabled() ||
		!validHexID(request.digest, 64) || !validHexID(request.anchorDigest, 64) || request.digest == request.anchorDigest {
		return errRelayDirectRouteDenied
	}
	gate := mailbox.gate
	publisher := relayDirectConsentPublisher{gate: gate, limits: mailbox.directConsent.limits}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()

	var ciphertext []byte
	var deadline, checkedAt time.Time
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		actor, sessionExpiry, err := publisher.resolveDeviceConsentSession(ctx, tx, binding, credential)
		if err != nil {
			return err
		}
		checkedAt = gate.clock()
		ciphertext, deadline, err = mailbox.readRefreshedConsentReceipt(ctx, tx, checkedAt, request.digest, request.anchorDigest, actor)
		if err != nil {
			return err
		}
		deadline = earlierRelayDeadline(deadline, time.UnixMilli(sessionExpiry))
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
	})
	if err != nil {
		return err
	}
	handoffAt := gate.clock()
	if handoffAt.UnixMilli() < checkedAt.UnixMilli() || !handoffAt.Before(deadline) {
		return errRelayDirectRouteDenied
	}
	handoff, cancel := context.WithTimeout(held, deadline.Sub(handoffAt))
	defer cancel()
	return relayMailboxHandoff(handoff, controller, func() error {
		return reply(struct {
			Ciphertext []byte `json:"ciphertext"`
		}{ciphertext})
	})
}

func (mailbox relayDeviceMailbox) readRefreshedConsentReceipt(ctx context.Context, tx *sql.Tx, now time.Time,
	digest, originalDigest string, actor relayDirectRoutePairParticipant,
) ([]byte, time.Time, error) {
	gate := mailbox.gate
	scope := gate.authority.scope
	publisher := relayDirectConsentPublisher{gate: gate, limits: mailbox.directConsent.limits}
	current, err := loadRelayDirectConsentOfferByDigest(ctx, tx, scope, digest)
	if err != nil {
		return nil, time.Time{}, errRelayDirectRouteDenied
	}
	status, err := mailbox.readDirectConsentStatus(ctx, tx, now, current.Terms, digest, actor)
	if err != nil || !status.Active {
		return nil, time.Time{}, errRelayDirectRouteDenied
	}
	original, err := publisher.readConsentRefreshAncestor(ctx, tx, current, originalDigest)
	if err != nil || (!strings.HasPrefix(original.Key.RequestID, relayDirectSiblingOfferPrefix) &&
		!strings.HasPrefix(original.Key.RequestID, relayDirectAlternateOfferPrefix)) {
		return nil, time.Time{}, errRelayDirectRouteDenied
	}
	retained := original.Terms.route.First
	if retained.Device != actor.Device {
		retained = original.Terms.route.Second
	}
	if retained.Device != actor.Device || retained.GrantID != actor.GrantID {
		return nil, time.Time{}, errRelayDirectRouteDenied
	}
	sibling, collection, err := mailbox.consentPreKeyEndpoints(ctx, tx, now, originalDigest, retained, original.Terms)
	if err != nil {
		return nil, time.Time{}, errRelayDirectRouteDenied
	}
	if err := requireConsentReceiptAllocation(ctx, tx, scope, originalDigest, collection, retained, sibling); err != nil {
		return nil, time.Time{}, err
	}
	present, err := relayStrictRouteTablePresent(ctx, tx, relaypolicy.ConsentSignalReceiptTable)
	if err != nil || !present {
		return nil, time.Time{}, errRelayDirectRouteDenied
	}
	ciphertext, expiry, err := relaypolicy.ReadConsentSignalReceipt(ctx, tx, scope, originalDigest)
	if err != nil {
		return nil, time.Time{}, err
	}
	deadline := min(status.ExpiresAtMS, collection.ExpiresAtMS, original.Terms.route.ExpiresAtMS)
	if ciphertext != nil {
		deadline = min(deadline, expiry)
	}
	if deadline <= now.UnixMilli() {
		return nil, time.Time{}, errRelayDirectRouteDenied
	}
	return ciphertext, time.UnixMilli(deadline), nil
}

// Traverse only completed refreshes. Each edge was written by the bilateral
// update in the same authority transaction as its route revisions. Strictly
// decreasing revisions and the authority row budget bound the history walk.
func (publisher relayDirectConsentPublisher) readConsentRefreshAncestor(ctx context.Context, tx *sql.Tx,
	current relayDirectConsentOffer, originalDigest string,
) (relayDirectConsentOffer, error) {
	denied := relayDirectConsentOffer{}
	scope := publisher.gate.authority.scope
	for range publisher.gate.authority.maxRows {
		anchor, ok := strings.CutPrefix(current.Key.RequestID, relayDirectRefreshOfferPrefix)
		if !ok {
			break
		}
		record, err := loadRelayDirectConsentRefresh(ctx, tx, scope, anchor)
		canonical, digestErr := current.Terms.digest(publisher.limits.policy)
		if err != nil || digestErr != nil || record.confirmations != 3 || record.digest != current.Digest ||
			canonical != current.Digest || current.Key.RequesterID != current.Terms.route.First.Device.ProfileID {
			return denied, errRelayDirectRouteDenied
		}
		previous, err := loadRelayDirectConsentOfferByDigest(ctx, tx, scope, anchor)
		if err != nil {
			return denied, errRelayDirectRouteDenied
		}
		older, newer := previous.Terms, current.Terms
		if older.pair() != newer.pair() || older.fence != newer.fence ||
			older.route.First.GrantID != newer.route.First.GrantID || older.route.Second.GrantID != newer.route.Second.GrantID ||
			older.route.ExpiresAtMS < newer.route.ExpiresAtMS || older.route.PolicyExpiresAtMS < newer.route.PolicyExpiresAtMS ||
			older.route.ExpectedRevisions[0]+1 != newer.route.ExpectedRevisions[0] ||
			older.route.ExpectedRevisions[1]+1 != newer.route.ExpectedRevisions[1] {
			return denied, errRelayDirectRouteDenied
		}
		if anchor == originalDigest {
			canonical, err := older.digest(publisher.limits.policy)
			if err != nil || canonical != anchor {
				return denied, errRelayDirectRouteDenied
			}
			return previous, nil
		}
		current = previous
	}
	return denied, errRelayDirectRouteDenied
}
