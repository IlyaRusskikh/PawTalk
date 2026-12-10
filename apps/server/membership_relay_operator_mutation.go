package main

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayOperatorMutation uint8

const (
	relayOperatorIssueGrant relayOperatorMutation = iota + 1
	relayOperatorRevokeGrant
	relayOperatorSetBan
)

const relayOperatorReadScopes = relaypolicy.RelayOperatorView | relaypolicy.RelayOperatorUsersView
const relayOperatorMutationScopes = relayOperatorReadScopes | relaypolicy.RelayOperatorUsersManage

var errRelayOperatorHeadChanged = errors.New("Relay operator authority head changed")
var errRelayOperatorMutationUnchanged = errors.New("Relay operator authority did not change")

type relayOperatorMutationIntent struct {
	kind         relayOperatorMutation
	scope        relaypolicy.FriendCodeScope
	expectedHead relayHostAuthorityHead
	operation    string
	profile      string
	grant        string
	expiresMS    int64
	banRevision  int64
	banned       bool
}

func (gate *relayAuthorityGate) changeRelayOperatorAuthority(ctx context.Context, intent relayOperatorMutationIntent,
	authorize func(context.Context, *sql.Tx) error) (relayHostAuthorityHead, error) {
	if gate == nil || gate.runtime == nil || gate.operatorAccess == nil || gate.clock == nil ||
		(gate.transition == nil && gate.denyPolicy == nil) || authorize == nil ||
		gate.authority.scope != intent.scope || !intent.expectedHead.valid() || !validHexID(intent.operation, 64) ||
		intent.operation == intent.expectedHead.Operation || !validHexID(intent.profile, 64) {
		return relayHostAuthorityHead{}, errRelayHostObservationDenied
	}
	// An operator bearer alone cannot occupy the room fence or query the Host.
	if err := gate.authorityTransaction(ctx, authorize); err != nil {
		return relayHostAuthorityHead{}, err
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
	if observation.head != intent.expectedHead {
		return relayHostAuthorityHead{}, errRelayOperatorHeadChanged
	}
	stamp := gate.clock()
	if intent.kind == relayOperatorIssueGrant {
		if gate.pausedIngress != nil {
			return relayHostAuthorityHead{}, errRelayIngressPaused
		}
		if gate.resourcePressure.constrained(stamp) {
			return relayHostAuthorityHead{}, errRelayResourcePressure
		}
	}
	var revoked []string
	var denyChange *relayDenyPolicyChange
	if intent.kind == relayOperatorSetBan {
		denyChange = &relayDenyPolicyChange{ProfileID: intent.profile, ExpectedRevision: intent.banRevision,
			Banned: intent.banned, ChangedAtMS: stamp.UnixMilli()}
	}
	successor, err := gate.changeObservedWithDeny(held, observation, intent.operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := verifyRelayWriteBoundary(ctx, tx,
			[]string{"relay_admission_grants", relaypolicy.ProfileBanTable, "relay_server_authority"}, true); err != nil {
			return err
		}
		if err := authorize(ctx, tx); err != nil {
			return err
		}
		ids, err := gate.applyRelayOperatorMutation(ctx, tx, intent, stamp)
		revoked = ids
		return err
	}, denyChange)
	if errors.Is(err, errRelayOperatorMutationUnchanged) && !gate.runtime.authorityUncertain {
		return observation.head, nil
	}
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	if intent.kind == relayOperatorIssueGrant {
		gate.recordOperation(relayOperationGrantIssued, 1)
	}
	var bannedProfile string
	if intent.kind == relayOperatorSetBan && intent.banned {
		bannedProfile = intent.profile
	}
	if len(revoked) != 0 || bannedProfile != "" {
		gate.runtime.retireRelayGrantSessions(bannedProfile, revoked)
	}
	if len(revoked) != 0 {
		gate.recordOperation(relayOperationGrantRevoked, int64(len(revoked)))
	}
	return successor, nil
}

func (gate *relayAuthorityGate) applyRelayOperatorMutation(ctx context.Context, tx *sql.Tx,
	intent relayOperatorMutationIntent, stamp time.Time) ([]string, error) {
	now := gate.clock().UnixMilli()
	switch intent.kind {
	case relayOperatorIssueGrant:
		if intent.expiresMS <= now || intent.expiresMS > relayHostSafeInteger {
			return nil, relaypolicy.ErrInvalidGrant
		}
		lifetime, err := gate.grantLifetimePolicy(ctx, tx)
		if err != nil {
			return nil, err
		}
		if intent.expiresMS-stamp.UnixMilli() > lifetime.EffectiveMaxMS {
			return nil, relaypolicy.ErrGrantLifetime
		}
		return nil, relaypolicy.IssueGrant(ctx, tx, stamp, *gate.operatorAccess, relaypolicy.GrantRequest{
			ID: intent.grant, ProfileID: intent.profile, Source: relaypolicy.OperatorGrant, ExpiresAt: time.UnixMilli(intent.expiresMS),
		})
	case relayOperatorRevokeGrant:
		expiry, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now, intent.profile, intent.grant)
		if err != nil {
			return nil, err
		}
		if expiry != intent.expiresMS {
			return nil, relaypolicy.ErrGrantExpiryChanged
		}
		return relaypolicy.RevokeGrantLineage(ctx, tx, stamp, intent.grant)
	case relayOperatorSetBan:
		result, revoked, err := relaypolicy.SetProfileBan(ctx, tx, stamp, intent.profile, intent.banRevision, intent.banned)
		if err == nil && result.Revision == intent.banRevision {
			return nil, errRelayOperatorMutationUnchanged
		}
		return revoked, err
	default:
		return nil, errRelayHostObservationDenied
	}
}
