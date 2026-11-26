package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

var errRelayEnrollmentDenied = errors.New("relay enrollment denied")

// relayEnrollmentIntent contains the exact operation approved by both
// identities. It is an internal contract pending qualification of the Friends
// device verifier and of the public challenge exchange.
type relayEnrollmentIntent struct {
	CommunityAPI       int
	ServerID           string
	CutoverDigest      string
	CommunityProfileID string
	CommunityDeviceID  string
	CommunitySessionID string
	RelayAudience      string
	RelayGeneration    string
	FriendsProfileID   string
	FriendsDeviceID    string
	FriendsRosterHead  string
	Nonce              string
	ExpiresAt          int64
	GrantExpiresAt     int64
}

func (intent relayEnrollmentIntent) frame() ([]byte, error) {
	return signatureFrame("pawtalk-community-relay-enrollment-prototype-v1",
		strconv.Itoa(intent.CommunityAPI), intent.ServerID, intent.CutoverDigest,
		intent.CommunityProfileID, intent.CommunityDeviceID, intent.CommunitySessionID, intent.RelayAudience, intent.RelayGeneration,
		intent.FriendsProfileID, intent.FriendsDeviceID, intent.FriendsRosterHead,
		intent.Nonce, strconv.FormatInt(intent.ExpiresAt, 10), strconv.FormatInt(intent.GrantExpiresAt, 10))
}

func (intent relayEnrollmentIntent) valid() bool {
	for _, id := range []string{intent.CommunityProfileID, intent.CommunityDeviceID,
		intent.RelayAudience, intent.RelayGeneration, intent.FriendsProfileID, intent.FriendsDeviceID,
		intent.FriendsRosterHead, intent.Nonce} {
		if !validHexID(id, 64) {
			return false
		}
	}
	return validHexID(intent.ServerID, 32) && validHexID(intent.CommunitySessionID, 32) &&
		((intent.CommunityAPI == membershipProtocol && intent.CutoverDigest == "") ||
			(intent.CommunityAPI == 3 && validHexID(intent.CutoverDigest, 64)))
}

// authorize must verify the server-issued intent, active relay policy,
// Community issuer limits and restore freshness. verifyFriends must verify
// consent to frame using the identified device under the current roster head.
// Both checks are local and use the Community writer snapshot.
type relayEnrollmentAuthority struct {
	Generation string
	Policy     relaypolicy.AdmissionPolicy
}
type authorizeRelayEnrollment func(context.Context, membershipIdentityQuery, relayEnrollmentIntent, time.Time) (relayEnrollmentAuthority, error)
type verifyFriendsEnrollment func(context.Context, membershipIdentityQuery, relayEnrollmentIntent, []byte) error

func (s *membershipStore) enrollCommunityRelay(ctx context.Context, intent relayEnrollmentIntent,
	communityToken, communitySignature string, authorize authorizeRelayEnrollment, verifyFriends verifyFriendsEnrollment,
) (string, error) {
	if !intent.valid() || authorize == nil || verifyFriends == nil {
		return "", errRelayEnrollmentDenied
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	frame, err := intent.frame()
	if err != nil {
		return "", err
	}
	_, key, err := protectedSigner(ctx, tx, intent.CommunityDeviceID)
	if err != nil {
		return "", err
	}
	signature, err := decodeFixed(communitySignature, ed25519.SignatureSize)
	if err != nil || !ed25519.Verify(key, frame, signature) {
		return "", errRelayEnrollmentDenied
	}
	now := s.now()
	if now.UnixMilli() >= intent.ExpiresAt {
		return "", errRelayEnrollmentDenied
	}
	if err := verifyFriends(ctx, tx, intent, frame); err != nil {
		return "", err
	}

	authority, err := authorize(ctx, tx, intent, s.now())
	if err != nil {
		return "", err
	}
	if authority.Generation != intent.RelayGeneration {
		return "", errRelayEnrollmentDenied
	}
	// Resolve live Community authority immediately before issuing the grant.
	// Both proof checks and quota admission use the same serialized snapshot.
	if err := s.verifyRelayEnrollmentMember(ctx, tx, intent, communityToken); err != nil {
		return "", err
	}
	now = s.now()
	if now.UnixMilli() >= intent.ExpiresAt {
		return "", errRelayEnrollmentDenied
	}

	// The nonce defines both unique keys. Retention must preserve that
	// uniqueness through the validity of the issued intent.
	grantID := "member-enrollment-" + intent.Nonce
	err = relaypolicy.IssueCommunityGrant(ctx, tx, now, authority.Policy, intent.CommunityAPI, intent.CommunityProfileID,
		relaypolicy.GrantRequest{ID: grantID, ProfileID: intent.FriendsProfileID, Source: relaypolicy.MembershipGrant,
			MembershipIncarnation: grantID, ExpiresAt: time.UnixMilli(intent.GrantExpiresAt)})
	if err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return grantID, nil
}

func (s *membershipStore) verifyRelayEnrollmentMember(ctx context.Context, tx *sql.Tx,
	intent relayEnrollmentIntent, communityToken string,
) error {
	var schema int
	var serverID string
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, "SELECT server_id FROM server_state WHERE id=1").Scan(&serverID); err != nil {
		return err
	}
	if serverID != intent.ServerID {
		return errRelayEnrollmentDenied
	}

	var member memberAccess
	var err error
	switch {
	case schema == membershipSchemaVersion && s.protectedBinding == "" && intent.CommunityAPI == membershipProtocol:
		member, err = s.sessionIdentity(ctx, tx, communityToken)
	case schema == protectedDataSchemaVersion && s.protectedBinding != "" && intent.CommunityAPI == 3:
		var cutover string
		if err := tx.QueryRowContext(ctx, "SELECT json_extract(record,'$.cutoverDigest') FROM protected_runtime_activation WHERE id=1").Scan(&cutover); err != nil {
			return err
		}
		if cutover != intent.CutoverDigest {
			return errRelayEnrollmentDenied
		}
		member, _, err = s.runtimeIdentityForToken(ctx, tx, communityToken)
	default:
		return errRelayEnrollmentDenied
	}
	if err != nil {
		return err
	}
	// Until linked-profile enrollment is qualified, bind only an exact match
	// between original and effective Community authority.
	if member.ProfileID != intent.CommunityProfileID || member.EffectiveProfileID != intent.CommunityProfileID ||
		member.DeviceID != intent.CommunityDeviceID || member.SessionID != intent.CommunitySessionID {
		return errRelayEnrollmentDenied
	}
	return nil
}
