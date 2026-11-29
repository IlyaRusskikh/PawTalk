package main

import (
	"context"
	"database/sql"
)

// The trusted issuer supplies terms by their canonical digest. Request fields
// never construct an offer, select Relay policy, or name the acting device.
// Standalone Relay does not configure this experimental adapter.
type relayDirectConsentHTTPPolicy struct {
	limits relayDirectConsentLimits
	// Resolve only previously issued terms for this actor. The callback runs
	// inside a writer snapshot and must be bounded and side-effect-free.
	issued func(context.Context, relayDirectRoutePairParticipant, string) (relayDirectConsentTerms, bool)
}

func (mailbox relayDeviceMailbox) directConsentHTTPEnabled() bool {
	policy, gate := mailbox.directConsent, mailbox.gate
	return policy != nil && policy.issued != nil && gate != nil && gate.runtime != nil &&
		gate.observe != nil && gate.transition != nil && policy.limits.valid(gate.authority.maxRows)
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
			return errRelayDirectRouteDenied
		}
		resolved, issued := policy.issued(ctx, actor, request.digest)
		if !issued {
			return errRelayDirectRouteDenied
		}
		digest, err := resolved.digest(policy.limits.policy)
		if err != nil || digest != request.digest || resolved.route.Scope != mailbox.gate.authority.scope {
			return errRelayDirectRouteDenied
		}
		first, second := resolved.route.First, resolved.route.Second
		switch request.op {
		case "confirmDirectConsent":
			if actor != first && actor != second {
				return errRelayDirectRouteDenied
			}
		case "invalidateDirectConsent":
			if actor.Device != first.Device && actor.Device != second.Device {
				return errRelayDirectRouteDenied
			}
		default:
			return errRelayDirectRouteDenied
		}
		terms = resolved
		return nil
	}); err != nil {
		return err
	}
	switch request.op {
	case "confirmDirectConsent":
		committed, err := publisher.confirmAuthenticated(ctx, terms, authenticate)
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
