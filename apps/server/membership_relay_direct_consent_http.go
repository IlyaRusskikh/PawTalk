package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"
)

// The trusted issuer supplies terms by their canonical digest. Request fields
// never construct an offer, select Relay policy, or name the acting device.
// Standalone Relay can configure the durable adapter through its owner policy.
type relayDirectConsentHTTPPolicy struct {
	limits                relayDirectConsentLimits
	maxOffers             int
	sibling               *relaySiblingConsentHTTPPolicy
	candidate             *relayCandidateConsentPolicy
	signalIdentity        bool
	readReceiptCapability bool
	standbyCapability     bool
	fileGalleryCapability bool
	filePreviewCapability bool
	consentPreKey         bool
	consentReceipt        bool
	// Resolve only previously issued terms for this actor using the supplied
	// writer snapshot. The lookup must be bounded and side-effect-free.
	issued func(context.Context, *sql.Tx, relayDirectRoutePairParticipant, string) (relayDirectConsentTerms, bool)
}

func (mailbox relayDeviceMailbox) directConsentHTTPEnabled() bool {
	policy, gate := mailbox.directConsent, mailbox.gate
	return policy != nil && gate != nil && gate.runtime != nil && gate.observe != nil && gate.transition != nil &&
		policy.limits.valid(gate.authority.maxRows) && (policy.issued != nil || mailbox.directConsentIssueHTTPEnabled())
}

func (mailbox relayDeviceMailbox) directConsentIssueHTTPEnabled() bool {
	policy, gate := mailbox.directConsent, mailbox.gate
	return policy != nil && gate != nil && gate.runtime != nil && gate.observe != nil && gate.transition != nil &&
		policy.limits.valid(gate.authority.maxRows) && policy.maxOffers > 0 && policy.maxOffers <= gate.authority.maxRows && mailbox.authorize != nil
}

func (mailbox relayDeviceMailbox) resolveDirectConsentTerms(ctx context.Context, tx *sql.Tx, request relayMailboxHTTPRequest,
	actor relayDirectRoutePairParticipant) (relayDirectConsentTerms, error) {
	policy := mailbox.directConsent
	var resolved relayDirectConsentTerms
	var issued bool
	if mailbox.directConsentIssueHTTPEnabled() {
		offer, err := loadRelayDirectConsentOfferByDigest(ctx, tx, mailbox.gate.authority.scope, request.digest)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return relayDirectConsentTerms{}, err
		}
		if err == nil && request.op == "confirmDirectConsent" && (strings.HasPrefix(offer.Key.RequestID, relayDirectRefreshOfferPrefix) ||
			strings.HasPrefix(offer.Key.RequestID, relayDirectReactivationOfferPrefix) ||
			strings.HasPrefix(offer.Key.RequestID, relayDirectAlternateOfferPrefix) ||
			strings.HasPrefix(offer.Key.RequestID, relayCandidateConsentOfferPrefix) && !mailbox.candidateConsentEnabled()) {
			return relayDirectConsentTerms{}, errRelayDirectRouteDenied
		}
		resolved, issued = offer.Terms, err == nil
	} else if policy.issued != nil {
		resolved, issued = policy.issued(ctx, tx, actor, request.digest)
	}
	if !issued {
		return relayDirectConsentTerms{}, errRelayDirectRouteDenied
	}
	digest, err := resolved.digest(policy.limits.policy)
	if err != nil || digest != request.digest || resolved.route.Scope != mailbox.gate.authority.scope || !resolved.pair().valid() {
		return relayDirectConsentTerms{}, errRelayDirectRouteDenied
	}
	first, second := resolved.route.First, resolved.route.Second
	switch request.op {
	case "confirmDirectConsent", "getConsentSignalIdentity", "getReadReceiptCapability", "getStandbyCapability",
		"getFileGalleryCapability", "publishFilePreviewCapability", "getFilePreviewCapability", "claimConsentPreKey", "publishConsentReceipt", "getConsentReceipt":
		if actor != first && actor != second {
			return relayDirectConsentTerms{}, errRelayDirectRouteDenied
		}
	case "lookupDirectConsent", "lookupDirectConsentV2", "invalidateDirectConsent":
		if actor.Device != first.Device && actor.Device != second.Device {
			return relayDirectConsentTerms{}, errRelayDirectRouteDenied
		}
	default:
		return relayDirectConsentTerms{}, errRelayDirectRouteDenied
	}
	return resolved, nil
}

func (mailbox relayDeviceMailbox) handleDirectConsentHTTP(ctx context.Context, request relayMailboxHTTPRequest,
	binding [32]byte, credential string, reply func(any) error) error {
	if !mailbox.directConsentHTTPEnabled() || !validHexID(request.digest, 64) ||
		(request.op == "invalidateDirectConsent" && !validHexID(request.requestID, 64)) {
		return errRelayDirectRouteDenied
	}
	policy := mailbox.directConsent
	publisher := relayDirectConsentPublisher{gate: mailbox.gate, limits: policy.limits}
	authenticate := publisher.deviceSessionActor(binding, credential)
	var terms relayDirectConsentTerms
	if err := mailbox.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		actor, err := authenticate(ctx, tx)
		if err != nil {
			return err
		}
		terms, err = mailbox.resolveDirectConsentTerms(ctx, tx, request, actor)
		return err
	}); err != nil {
		return err
	}
	switch request.op {
	case "confirmDirectConsent":
		var authorizeNewVote func(context.Context, *sql.Tx, time.Time) error
		if mailbox.temporarySiblingStore() != nil {
			authorizeNewVote = func(ctx context.Context, tx *sql.Tx, now time.Time) error {
				offer, err := loadRelayDirectConsentOfferByDigest(ctx, tx, mailbox.gate.authority.scope, request.digest)
				if err != nil || offer.Terms != terms {
					return errRelayDirectRouteDenied
				}
				return mailbox.verifyTemporarySiblingOffer(ctx, tx, now, offer)
			}
		}
		committed, err := publisher.confirmAuthenticatedInScope(ctx, terms, authenticate, authorizeNewVote)
		if err != nil {
			return err
		}
		// Reports the historical commit result, without asserting an active
		// route after a subsequent security-state change.
		return reply(map[string]bool{"committed": committed})
	case "invalidateDirectConsent":
		if err := publisher.invalidateDeviceSession(ctx, terms.pair(), terms.fence, request.requestID, binding, credential); err != nil {
			return err
		}
		return reply(map[string]bool{"ok": true})
	default:
		return errRelayDirectRouteDenied
	}
}

type relayDirectConsentHTTPStatus struct {
	Active          bool  `json:"active"`
	SendRevision    int64 `json:"sendRevision,omitempty"`
	ReceiveRevision int64 `json:"receiveRevision,omitempty"`
	ExpiresAtMS     int64 `json:"expiresAtMs,omitempty"`
}

func (mailbox relayDeviceMailbox) lookupDirectConsentHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error, withTTL bool) error {
	if !mailbox.directConsentHTTPEnabled() || mailbox.authorize == nil || !validHexID(request.digest, 64) {
		return errRelayDirectRouteDenied
	}
	if withTTL && mailbox.maxTTL <= 0 {
		return errRelayDirectRouteDenied
	}
	gate := mailbox.gate
	publisher := relayDirectConsentPublisher{gate: gate, limits: mailbox.directConsent.limits}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	var status relayDirectConsentHTTPStatus
	var sessionDeadline time.Time
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		actor, sessionExpiresMS, err := publisher.resolveDeviceConsentSession(ctx, tx, binding, credential)
		if err != nil {
			return err
		}
		sessionDeadline = time.UnixMilli(sessionExpiresMS)
		terms, err := mailbox.resolveDirectConsentTerms(ctx, tx, request, actor)
		if err != nil {
			return err
		}
		status, err = mailbox.readDirectConsentStatus(ctx, tx, gate.clock(), terms, request.digest, actor)
		if err != nil {
			return err
		}
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
	})
	if err != nil {
		return err
	}
	now := gate.clock()
	if !sessionDeadline.After(now) {
		return errRelayDirectRouteDenied
	}
	// Bound even an inactive response to the session. Keep the route expiry
	// in an active result independent from this response's write deadline.
	deadline := sessionDeadline
	if status.Active {
		routeDeadline := time.UnixMilli(status.ExpiresAtMS)
		if !routeDeadline.After(now) {
			status = relayDirectConsentHTTPStatus{}
		} else {
			deadline = earlierRelayDeadline(deadline, routeDeadline)
		}
	}
	handoff, cancel := context.WithTimeout(held, deadline.Sub(now))
	defer cancel()
	if !withTTL {
		return relayMailboxHandoff(handoff, controller, func() error { return reply(status) })
	}
	// Version 2 binds the TTL ceilings to the same authenticated route lookup.
	// Legacy callers retain the exact version-1 response shape.
	result := map[string]any{"version": 2, "active": status.Active}
	if status.Active {
		attachmentTTL := int64(0)
		if mailbox.attachments != nil && mailbox.attachments.limits.MaxTTL > 0 {
			attachmentTTL = min(mailbox.maxTTL, mailbox.attachments.limits.MaxTTL).Milliseconds()
		}
		result["sendRevision"] = status.SendRevision
		result["receiveRevision"] = status.ReceiveRevision
		result["expiresAtMs"] = status.ExpiresAtMS
		result["observedAtMs"] = now.UnixMilli()
		result["maxMessageTTLms"] = mailbox.maxTTL.Milliseconds()
		result["maxAttachmentTTLms"] = attachmentTTL
	}
	return relayMailboxHandoff(handoff, controller, func() error { return reply(result) })
}

// A completed ledger entry is historical evidence. The pair is active only
// while both stored permissions still match the precise issued terms.
func (mailbox relayDeviceMailbox) readDirectConsentStatus(ctx context.Context, tx *sql.Tx, now time.Time,
	terms relayDirectConsentTerms, digest string, actor relayDirectRoutePairParticipant) (relayDirectConsentHTTPStatus, error) {
	inactive := relayDirectConsentHTTPStatus{}
	pair, route := terms.pair(), terms.route
	addresses := directRoutePairAddresses(pair.first, pair.second)
	if !validDirectRoutePairMutation(tx, pair.scope, now, addresses[0], route.ExpectedRevisions) ||
		route.ExpiresAtMS <= now.UnixMilli() || route.ExpiresAtMS > route.PolicyExpiresAtMS || route.PolicyExpiresAtMS > relayHostSafeInteger ||
		(actor != route.First && actor != route.Second) {
		return inactive, nil
	}
	present, err := relayStrictRouteTablePresent(ctx, tx, relayDirectConsentTable)
	if err != nil || !present {
		return inactive, err
	}
	record, err := loadRelayDirectConsent(ctx, tx, pair)
	if errors.Is(err, sql.ErrNoRows) {
		return inactive, nil
	}
	if err != nil {
		return inactive, err
	}
	if record.confirmations != 3 || record.digest != digest || record.fence != terms.fence ||
		record.challenge != terms.challenge || record.challengeEnds != terms.challengeExpires {
		return inactive, nil
	}
	current, err := loadDirectRoutePair(ctx, tx, pair.scope, addresses)
	if errors.Is(err, errRelayDirectRouteDenied) {
		return inactive, nil
	}
	if err != nil {
		return inactive, err
	}
	participants := [2]relayDirectRoutePairParticipant{route.First, route.Second}
	expires := time.UnixMilli(route.ExpiresAtMS)
	for i, participant := range participants {
		roster, err := loadRelayRoster(ctx, tx, pair.scope, participant.Device.ProfileID)
		if err != nil || roster.head != participant.RosterHead {
			return inactive, nil
		}
		permission := current[i]
		if permission.Revision != route.ExpectedRevisions[i]+1 || permission.ExpiresAtMS != route.ExpiresAtMS ||
			permission.SenderGrantID != participant.GrantID || permission.RecipientGrantID != participants[1-i].GrantID {
			return inactive, nil
		}
		deadline, err := directPermissionDeadline(ctx, tx, now, permission)
		if err != nil {
			return inactive, nil
		}
		window, err := mailbox.checkRoute(ctx, tx, addresses[i], now)
		if err != nil || window.Revision != permission.Revision || window.SenderGrantID != permission.SenderGrantID ||
			window.RecipientGrantID != permission.RecipientGrantID {
			return inactive, nil
		}
		expires = earlierRelayDeadline(expires, earlierRelayDeadline(deadline, window.ExpiresAt))
	}
	send := 0
	if actor.Device == pair.second {
		send = 1
	}
	return relayDirectConsentHTTPStatus{Active: true, SendRevision: current[send].Revision,
		ReceiveRevision: current[1-send].Revision, ExpiresAtMS: expires.UnixMilli()}, nil
}
