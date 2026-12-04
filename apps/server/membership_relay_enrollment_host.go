package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"slices"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

var errRelayEnrollmentUnchanged = errors.New("Relay enrollment already has a current grant")

type relayProtectedEnrollmentGrant struct {
	GrantID     string
	ExpiresAtMS int64
	Reused      bool
}

// The already qualified caller supplies an immutable server-issued intent
// verifier and an explicit policy. This operation authenticates Community API
// 3 and changes only Relay grant and membership-incarnation authority.
func (gate *relayAuthorityGate) enrollProtectedCommunityRelay(ctx context.Context, intent relayEnrollmentIntent,
	communityToken, communitySignature, friendsSignature string, proof relayRosterProof, authorize authorizeRelayEnrollment,
) (relayProtectedEnrollmentGrant, error) {
	if gate == nil || gate.runtime == nil || gate.clock == nil || gate.observe == nil || gate.transition == nil ||
		intent.CommunityAPI != 3 || !intent.valid() || authorize == nil || len(proof.Record.Devices) > 10 ||
		len(communitySignature) != 86 || len(friendsSignature) != 86 {
		return relayProtectedEnrollmentGrant{}, errRelayEnrollmentDenied
	}
	scope := gate.authority.scope
	if intent.RelayAudience != scope.RelayID || intent.RelayGeneration != scope.GenerationID {
		return relayProtectedEnrollmentGrant{}, errRelayEnrollmentDenied
	}
	proof.Record.Devices = slices.Clone(proof.Record.Devices)
	verified, err := verifyRelayRoster(proof)
	if err != nil || verified.profileID != intent.FriendsProfileID || verified.head != intent.FriendsRosterHead {
		return relayProtectedEnrollmentGrant{}, errRelayEnrollmentDenied
	}
	var deviceKey []byte
	for _, device := range proof.Record.Devices {
		if device.DeviceID == intent.FriendsDeviceID {
			deviceKey, err = decodeFixed(device.DeviceKey, ed25519.PublicKeySize)
			break
		}
	}
	if err != nil || len(deviceKey) != ed25519.PublicKeySize {
		return relayProtectedEnrollmentGrant{}, errRelayEnrollmentDenied
	}
	signature, err := decodeFixed(friendsSignature, ed25519.SignatureSize)
	if err != nil {
		return relayProtectedEnrollmentGrant{}, errRelayEnrollmentDenied
	}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return relayProtectedEnrollmentGrant{}, err
	}
	defer release()
	operation, err := randomHex(32)
	if err != nil {
		return relayProtectedEnrollmentGrant{}, err
	}
	// SQLite and Manager hash the issue timestamp. Keep the staged write
	// deterministic while checking every deadline against the current clock.
	issuedAt := gate.clock()
	// The same decision applies when staging and replaying the Host mutation.
	constrained := gate.resourcePressure.constrained(issuedAt)
	deadline := min(intent.ExpiresAt, intent.GrantExpiresAt, proof.Record.ExpiresMS)
	var grant relayProtectedEnrollmentGrant
	store := gate.runtime.store
	head, err := gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		verifyFriends := func(ctx context.Context, _ membershipIdentityQuery, _ relayEnrollmentIntent, frame []byte) error {
			if gate.clock().UnixMilli() >= deadline || !ed25519.Verify(deviceKey, frame, signature) {
				return errRelayEnrollmentDenied
			}
			return verifyRelayEnrollmentRosterContinuity(ctx, tx, scope, verified, intent.FriendsDeviceID)
		}
		authority, _, err := store.prepareRelayEnrollment(ctx, tx, intent, communityToken, communitySignature, authorize, verifyFriends)
		if err != nil {
			return err
		}
		now := gate.clock()
		if now.Before(issuedAt) || now.UnixMilli() >= deadline {
			return errRelayEnrollmentDenied
		}
		grant, err = readProtectedRelayEnrollmentGrant(ctx, tx, intent, now)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if !grant.Reused {
			if gate.pausedIngress != nil {
				return errRelayIngressPaused
			}
			if constrained {
				return errRelayResourcePressure
			}
			grantID, err := issueRelayEnrollmentGrant(ctx, tx, intent, authority.Policy, issuedAt)
			if err != nil {
				return err
			}
			grant = relayProtectedEnrollmentGrant{GrantID: grantID, ExpiresAtMS: intent.GrantExpiresAt}
			if err := verifyRelayEnrollmentGrant(ctx, tx, intent.FriendsProfileID, grant, now); err != nil {
				return err
			}
		}
		if room := store.temporaryRelayActivation; room != nil && room.Binding == store.protectedBinding && gate.pausedIngress == nil && !constrained {
			changed, err := rememberRelayTemporaryEnrollment(ctx, tx, scope, *room, intent, grant, proof.Record.ExpiresMS,
				issuedAt, authority.Policy.Capacity.TotalProfiles)
			if changed || err != nil {
				return err
			}
		}
		if grant.Reused {
			return errRelayEnrollmentUnchanged
		}
		return nil
	})
	if err != nil && (!errors.Is(err, errRelayEnrollmentUnchanged) || gate.runtime.authorityUncertain) {
		return relayProtectedEnrollmentGrant{}, err
	}
	if errors.Is(err, errRelayEnrollmentUnchanged) {
		head = observation.head
	} else if !grant.Reused {
		gate.recordOperation(relayOperationGrantIssued, 1)
	}
	if err := gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		current, err := gate.authority.current(ctx, tx)
		if err != nil {
			return err
		}
		if current != head {
			return errRelayServerAuthorityMismatch
		}
		now := gate.clock()
		if now.Before(issuedAt) || now.UnixMilli() >= deadline {
			return errRelayEnrollmentDenied
		}
		if err := store.verifyRelayEnrollmentMember(ctx, tx, intent, communityToken); err != nil {
			return err
		}
		return verifyRelayEnrollmentGrant(ctx, tx, intent.FriendsProfileID, grant, now)
	}); err != nil {
		return relayProtectedEnrollmentGrant{}, err
	}
	return grant, nil
}

func verifyRelayEnrollmentGrant(ctx context.Context, tx *sql.Tx, profileID string, grant relayProtectedEnrollmentGrant, now time.Time) error {
	expires, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), profileID, grant.GrantID)
	if err != nil || expires != grant.ExpiresAtMS {
		return errRelayEnrollmentDenied
	}
	return nil
}

// Read one current basis for this Community member. A fresh authorization
// may recover an older active grant after a lost response, but never extends
// its expiry or creates a second basis implicitly. A genuinely ended binding
// still goes through IssueCommunityGrant's admission and revocation rules.
func readProtectedRelayEnrollmentGrant(ctx context.Context, tx *sql.Tx, intent relayEnrollmentIntent, now time.Time) (relayProtectedEnrollmentGrant, error) {
	rows, err := tx.QueryContext(ctx, `SELECT g.grant_id,g.profile_id,g.expires_at_ms,m.relay_profile_id
		FROM main.relay_community_memberships m JOIN main.relay_admission_grants g ON g.membership_incarnation=m.incarnation
		WHERE m.community_api=? AND m.community_profile_id=? AND m.ended_at_ms IS NULL
		  AND g.source=? AND g.revoked_at_ms IS NULL AND g.expires_at_ms>?
		ORDER BY g.grant_id LIMIT 2`, intent.CommunityAPI, intent.CommunityProfileID, relaypolicy.MembershipGrant, now.UnixMilli())
	if err != nil {
		return relayProtectedEnrollmentGrant{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return relayProtectedEnrollmentGrant{}, err
		}
		return relayProtectedEnrollmentGrant{}, sql.ErrNoRows
	}
	grant := relayProtectedEnrollmentGrant{Reused: true}
	var profileID, boundProfileID string
	if err := rows.Scan(&grant.GrantID, &profileID, &grant.ExpiresAtMS, &boundProfileID); err != nil {
		return relayProtectedEnrollmentGrant{}, err
	}
	if profileID != boundProfileID || rows.Next() || grant.ExpiresAtMS > intent.GrantExpiresAt {
		return relayProtectedEnrollmentGrant{}, errRelayEnrollmentDenied
	}
	if err := rows.Err(); err != nil {
		return relayProtectedEnrollmentGrant{}, err
	}
	if boundProfileID != intent.FriendsProfileID {
		return relayProtectedEnrollmentGrant{}, relaypolicy.ErrCommunityProfileBound
	}
	if err := rows.Close(); err != nil {
		return relayProtectedEnrollmentGrant{}, err
	}
	if err := verifyRelayEnrollmentGrant(ctx, tx, profileID, grant, now); err != nil {
		return relayProtectedEnrollmentGrant{}, err
	}
	return grant, nil
}

func verifyRelayEnrollmentRosterContinuity(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	proof verifiedRelayRoster, deviceID string) error {
	current, err := loadRelayRoster(ctx, tx, scope, proof.profileID)
	if err == nil {
		if current.quarantined || current.head != proof.head || current.proof.Root != proof.proof.Root {
			return errRelayEnrollmentDenied
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// An independent device can confirm a membership only after the roster
	// writer has published its exact authority to this Relay generation.
	if proof.proof.Record.Revision != 1 || proof.proof.Approval.WriterDevice != deviceID {
		return errRelayEnrollmentDenied
	}
	// Some compatible databases predate optional roster history. With a
	// history table, a missing current row and surviving history is a gap.
	present, err := relayStrictRouteTablePresent(ctx, tx, relayRosterHistoryTable)
	if err != nil || !present {
		return err
	}
	var prior bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM main.relay_session_roster_history
		WHERE relay_id=? AND generation_id=? AND profile_id=?)`, scope.RelayID, scope.GenerationID, proof.profileID).Scan(&prior); err != nil {
		return err
	}
	if prior {
		return errRelayEnrollmentDenied
	}
	return nil
}
