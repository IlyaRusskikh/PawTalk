package main

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

var errRelayGrantExpiryUnchanged = errors.New("Relay grant expiry did not change")

type relayGrantExpiryIntent struct {
	Scope        relaypolicy.FriendCodeScope
	ExpectedHead relayHostAuthorityHead
	Operation    string
	ProfileID    string
	Change       relaypolicy.GrantExpiryChange
}

// changeRelayGrantExpiry requires an authority check from the authenticated
// operator path. It repeats that check on both passes through the writer.
func (gate *relayAuthorityGate) changeRelayGrantExpiry(ctx context.Context, intent relayGrantExpiryIntent,
	limits relaypolicy.GrantLimits, authorize func(context.Context, *sql.Tx, relayGrantExpiryIntent) error) (relayHostAuthorityHead, error) {
	if gate == nil || gate.runtime == nil || gate.clock == nil || gate.transition == nil || authorize == nil ||
		gate.authority.scope != intent.Scope || !intent.ExpectedHead.valid() ||
		!validHexID(intent.Operation, 64) || !validHexID(intent.ProfileID, 64) {
		return relayHostAuthorityHead{}, errRelayHostObservationDenied
	}
	fence := gate.runtime.store.relayEffectFence()
	if !fence.TryLock() {
		return relayHostAuthorityHead{}, errRelayHostObservationDenied
	}
	held, observation, release, err := gate.holdCurrentFenced(ctx, fence.Unlock)
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	defer release()
	if observation.head != intent.ExpectedHead {
		return relayHostAuthorityHead{}, errRelayHostObservationDenied
	}

	now := gate.clock()
	successor, err := gate.changeObserved(held, observation, intent.Operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := verifyRelayWriteBoundary(ctx, tx, []string{"relay_admission_grants", "relay_server_authority"}, true); err != nil {
			return err
		}
		if err := authorize(ctx, tx, intent); err != nil {
			return err
		}
		if _, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), intent.ProfileID, intent.Change.GrantID); err != nil {
			return err
		}
		effectiveLimits := limits
		if gate.operatorAccess != nil && intent.Change.ExpiresAt.After(intent.Change.ExpectedExpiresAt) {
			lifetime, err := gate.grantLifetimePolicy(ctx, tx)
			if err != nil {
				return err
			}
			effectiveLimits.MaxLifetime = min(limits.MaxLifetime, time.Duration(lifetime.EffectiveMaxMS)*time.Millisecond)
		}
		changed, err := relaypolicy.ChangeGrantExpiry(ctx, tx, now, effectiveLimits, intent.Change)
		if err == nil && !changed {
			return errRelayGrantExpiryUnchanged
		}
		return err
	})
	if errors.Is(err, errRelayGrantExpiryUnchanged) {
		return observation.head, nil
	}
	return successor, err
}
