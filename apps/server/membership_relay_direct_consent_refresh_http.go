package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"
)

type relayDirectConsentRefreshIssueReply struct {
	relayDirectConsentIssueReply
	LocalRosterHead string `json:"localRosterHead"`
	PeerRosterHead  string `json:"peerRosterHead"`
}

func (mailbox relayDeviceMailbox) directConsentRefreshHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error,
) error {
	if !mailbox.directConsentIssueHTTPEnabled() || !validHexID(request.digest, 64) {
		return errRelayDirectRouteDenied
	}
	policy, gate := mailbox.directConsent, mailbox.gate
	publisher := relayDirectConsentPublisher{gate: gate, limits: policy.limits}
	var window relayDirectConsentIssueWindow
	switch request.op {
	case "issueDirectConsentRefresh":
		challenge, err := randomHex(32)
		if err != nil {
			return err
		}
		now := gate.clock()
		window = relayDirectConsentIssueWindow{challenge: challenge, challengeEnds: now.Add(policy.limits.challengeTTL),
			leaseEnds: now.Add(policy.limits.maxLease), policyEnds: now.Add(policy.limits.maxLease)}
	case "confirmDirectConsentRefresh":
		if !validHexID(request.anchorDigest, 64) || request.digest == request.anchorDigest {
			return errRelayDirectRouteDenied
		}
	default:
		return errRelayDirectRouteDenied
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
	var result any
	var deadline time.Time
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		now := gate.clock()
		actor, expiresMS, err := publisher.resolveDeviceConsentSession(ctx, tx, binding, credential)
		if err != nil || expiresMS <= now.UnixMilli() {
			return errRelayDirectRouteDenied
		}
		deadline = time.UnixMilli(expiresMS)
		if request.op == "confirmDirectConsentRefresh" {
			committed, err := publisher.confirmSamePairConsentRefresh(ctx, tx, now, actor, request.anchorDigest, request.digest)
			result = map[string]bool{"committed": committed}
			return err
		}

		terms, issueErr := publisher.issueSamePairConsentRefresh(ctx, tx, now, actor, request.digest, window, policy.maxOffers)
		if issueErr != nil && !errors.Is(issueErr, errRelayDirectConsentUnchanged) {
			return issueErr
		}
		digest, err := terms.digest(policy.limits.policy)
		if err != nil || !validHexID(digest, 64) || digest == request.digest {
			return errRelayDirectRouteDenied
		}
		offerDeadline := time.UnixMilli(terms.challengeExpires)
		if !offerDeadline.After(now) {
			status, err := mailbox.readDirectConsentStatus(ctx, tx, now, terms, digest, actor)
			if err != nil || !status.Active {
				return errRelayDirectRouteDenied
			}
			offerDeadline = time.UnixMilli(status.ExpiresAtMS)
		}
		deadline = earlierRelayDeadline(deadline, offerDeadline)
		ours, peer := terms.route.First, terms.route.Second
		if ours != actor {
			ours, peer = peer, ours
		}
		if ours != actor {
			return errRelayDirectRouteDenied
		}
		result = relayDirectConsentRefreshIssueReply{
			relayDirectConsentIssueReply: directConsentOfferReply(terms, digest, actor),
			LocalRosterHead:              ours.RosterHead,
			PeerRosterHead:               peer.RosterHead,
		}
		return issueErr
	})
	if err != nil && (!errors.Is(err, errRelayDirectConsentUnchanged) || gate.runtime.authorityUncertain) {
		return err
	}
	remaining := deadline.Sub(gate.clock())
	if remaining <= 0 || result == nil {
		return errRelayDirectRouteDenied
	}
	handoff, cancel := context.WithTimeout(held, remaining)
	defer cancel()
	return relayMailboxHandoff(handoff, controller, func() error { return reply(result) })
}
