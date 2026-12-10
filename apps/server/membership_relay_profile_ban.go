package main

import (
	"context"
	"database/sql"
	"errors"

	"pawtalk/server/internal/relaypolicy"
)

var errRelayProfileBanUnchanged = errors.New("Relay profile ban did not change")

func (gate *relayAuthorityGate) ensureRelayProfileBanSchema(ctx context.Context) error {
	var present bool
	if err := gate.authorityTransaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		present, err = relayStrictRouteTablePresent(ctx, tx, relaypolicy.ProfileBanTable)
		return err
	}); err != nil || present {
		return err
	}
	// No rows means the additive schema has no effect on a legacy digest.
	return gate.withCurrent(ctx, relaypolicy.EnsureProfileBanSchema)
}

// setRelayProfileBan is a private operation for a caller that has already
// authorized the exact Relay moderation action. A Community session by itself
// does not grant that authority.
func (gate *relayAuthorityGate) setRelayProfileBan(ctx context.Context, scope relaypolicy.FriendCodeScope,
	operation, profile string, expected int64, banned bool) (relaypolicy.ProfileBan, error) {
	if gate == nil || gate.clock == nil || (gate.transition == nil && gate.denyPolicy == nil) || gate.authority.scope != scope ||
		!validHexID(operation, 64) || !validHexID(profile, 64) {
		return relaypolicy.ProfileBan{}, errRelayHostObservationDenied
	}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return relaypolicy.ProfileBan{}, err
	}
	defer release()
	now := gate.clock()
	var result relaypolicy.ProfileBan
	var grants []string
	change := &relayDenyPolicyChange{ProfileID: profile, ExpectedRevision: expected,
		Banned: banned, ChangedAtMS: now.UnixMilli()}
	_, err = gate.changeObservedWithDeny(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := verifyRelayWriteBoundary(ctx, tx,
			[]string{relaypolicy.ProfileBanTable, "relay_admission_grants", "relay_server_authority"}, true); err != nil {
			return err
		}
		var err error
		result, grants, err = relaypolicy.SetProfileBan(ctx, tx, now, profile, expected, banned)
		if err == nil && result.Revision == expected {
			return errRelayProfileBanUnchanged
		}
		return err
	}, change)
	if err != nil && !errors.Is(err, errRelayProfileBanUnchanged) {
		return relaypolicy.ProfileBan{}, err
	}
	if err == nil {
		gate.recordOperation(relayOperationGrantRevoked, int64(len(grants)))
	}
	if result.Banned {
		gate.runtime.retireRelayGrantSessions(profile, grants)
	}
	return result, nil
}

func (runtime *relaySessionRuntime) retireRelayGrantSessions(bannedProfile string, grants []string) {
	revoked := make(map[string]struct{}, len(grants))
	for _, grant := range grants {
		revoked[grant] = struct{}{}
	}
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	for nonce, pending := range runtime.pending {
		if _, found := revoked[pending.admissionGrantID]; found || pending.Claim.ProfileID == bannedProfile {
			delete(runtime.pending, nonce)
		}
	}
	for digest, session := range runtime.active {
		if _, found := revoked[session.GrantID]; found || session.Claim.ProfileID == bannedProfile {
			delete(runtime.active, digest)
		}
	}
}
