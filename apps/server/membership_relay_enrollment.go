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
	CommunityAPI       int    `json:"communityApi"`
	ServerID           string `json:"serverId"`
	CutoverDigest      string `json:"cutoverDigest"`
	CommunityProfileID string `json:"communityProfileId"`
	CommunityDeviceID  string `json:"communityDeviceId"`
	CommunitySessionID string `json:"communitySessionId"`
	RelayAudience      string `json:"relayAudience"`
	RelayGeneration    string `json:"relayGeneration"`
	FriendsProfileID   string `json:"friendsProfileId"`
	FriendsDeviceID    string `json:"friendsDeviceId"`
	FriendsRosterHead  string `json:"friendsRosterHead"`
	Nonce              string `json:"nonce"`
	ExpiresAt          int64  `json:"expiresAt"`
	GrantExpiresAt     int64  `json:"grantExpiresAt"`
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

	authority, now, err := s.prepareRelayEnrollment(ctx, tx, intent, communityToken, communitySignature, authorize, verifyFriends)
	if err != nil {
		return "", err
	}
	grantID, err := issueRelayEnrollmentGrant(ctx, tx, intent, authority.Policy, now)
	if err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return grantID, nil
}

// This verification runs entirely inside the caller's existing writer scope.
// A Host-gated caller can re-run it against the same intent before commit.
func (s *membershipStore) prepareRelayEnrollment(ctx context.Context, tx *sql.Tx, intent relayEnrollmentIntent,
	communityToken, communitySignature string, authorize authorizeRelayEnrollment, verifyFriends verifyFriendsEnrollment,
) (relayEnrollmentAuthority, time.Time, error) {
	if tx == nil || !intent.valid() || authorize == nil || verifyFriends == nil {
		return relayEnrollmentAuthority{}, time.Time{}, errRelayEnrollmentDenied
	}
	frame, err := intent.frame()
	if err != nil {
		return relayEnrollmentAuthority{}, time.Time{}, err
	}
	_, key, err := protectedSigner(ctx, tx, intent.CommunityDeviceID)
	if err != nil {
		return relayEnrollmentAuthority{}, time.Time{}, err
	}
	signature, err := decodeFixed(communitySignature, ed25519.SignatureSize)
	if err != nil || !ed25519.Verify(key, frame, signature) {
		return relayEnrollmentAuthority{}, time.Time{}, errRelayEnrollmentDenied
	}
	now := s.now()
	if now.UnixMilli() >= intent.ExpiresAt {
		return relayEnrollmentAuthority{}, time.Time{}, errRelayEnrollmentDenied
	}
	if err := verifyFriends(ctx, tx, intent, frame); err != nil {
		return relayEnrollmentAuthority{}, time.Time{}, err
	}

	authority, err := authorize(ctx, tx, intent, s.now())
	if err != nil {
		return relayEnrollmentAuthority{}, time.Time{}, err
	}
	if authority.Generation != intent.RelayGeneration {
		return relayEnrollmentAuthority{}, time.Time{}, errRelayEnrollmentDenied
	}
	// Resolve live Community authority immediately before issuing the grant.
	// Both proof checks and quota admission use the same serialized snapshot.
	if err := s.verifyRelayEnrollmentMember(ctx, tx, intent, communityToken); err != nil {
		return relayEnrollmentAuthority{}, time.Time{}, err
	}
	now = s.now()
	if now.UnixMilli() >= intent.ExpiresAt {
		return relayEnrollmentAuthority{}, time.Time{}, errRelayEnrollmentDenied
	}
	return authority, now, nil
}

func issueRelayEnrollmentGrant(ctx context.Context, tx *sql.Tx, intent relayEnrollmentIntent,
	policy relaypolicy.AdmissionPolicy, now time.Time) (string, error) {
	// The nonce defines both unique keys. Retention must preserve that
	// uniqueness through the validity of the issued intent.
	grantID := "member-enrollment-" + intent.Nonce
	err := relaypolicy.IssueCommunityGrant(ctx, tx, now, policy, intent.CommunityAPI, intent.CommunityProfileID,
		relaypolicy.GrantRequest{ID: grantID, ProfileID: intent.FriendsProfileID, Source: relaypolicy.MembershipGrant,
			MembershipIncarnation: grantID, ExpiresAt: time.UnixMilli(intent.GrantExpiresAt)})
	if err != nil {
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
	case s.protectedBinding != "" && intent.CommunityAPI == 3:
		if err := s.verifyProtectedRelayEnrollmentCutover(ctx, tx, schema, intent); err != nil {
			return err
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

func (s *membershipStore) verifyProtectedRelayEnrollmentCutover(ctx context.Context, tx *sql.Tx, schema int, intent relayEnrollmentIntent) error {
	cutover, err := s.readProtectedRelayCutover(ctx, tx, schema, intent.ServerID)
	if err != nil {
		return err
	}
	if cutover != intent.CutoverDigest {
		return errRelayEnrollmentDenied
	}
	return nil
}

func (s *membershipStore) readProtectedRelayCutover(ctx context.Context, tx *sql.Tx, schema int, expectedServerID string) (string, error) {
	var cutover string
	switch schema {
	case membershipSchemaVersion:
		// Protected selfhost uses the original in-memory schema. Only its
		// live signed bootstrap can mint this process-local activation view.
		activation := s.temporaryRelayActivation
		if activation == nil || activation.ServerID != expectedServerID || activation.Binding != s.protectedBinding ||
			!validHexID(activation.AnchorDigest, 64) || !validHexID(activation.Binding, 64) {
			return "", errRelayEnrollmentDenied
		}
		var anchor string
		if err := tx.QueryRowContext(ctx, `SELECT digest FROM main.protected_policy_proofs WHERE revision=1`).Scan(&anchor); err != nil {
			return "", err
		}
		if anchor != activation.AnchorDigest {
			return "", errRelayEnrollmentDenied
		}
		cutover = activation.CutoverDigest
	case protectedDataSchemaVersion:
		if err := tx.QueryRowContext(ctx, `SELECT json_extract(record,'$.cutoverDigest')
			FROM main.protected_runtime_activation WHERE id=1 AND json_extract(record,'$.serverId')=?`, expectedServerID).Scan(&cutover); err != nil {
			return "", err
		}
	case protectedStandaloneSchemaVersion:
		var serverID, binding string
		// Fresh permanent rooms use the receipt that startup verified against
		// the signed policy anchor. Check its exact identity in this snapshot.
		if err := tx.QueryRowContext(ctx, `SELECT json_extract(b.receipt,'$.cutoverDigest'),
			json_extract(b.receipt,'$.serverId'),json_extract(b.receipt,'$.binding')
			FROM main.protected_standalone_bootstrap b JOIN main.protected_policy_proofs p
			ON p.revision=1 AND p.digest=json_extract(b.receipt,'$.anchorDigest')
			WHERE b.id=1 AND b.receipt IS NOT NULL AND b.token_hash='' AND b.expires_at=0`).Scan(&cutover, &serverID, &binding); err != nil {
			return "", err
		}
		if serverID != expectedServerID || binding != s.protectedBinding {
			return "", errRelayEnrollmentDenied
		}
	default:
		return "", errRelayEnrollmentDenied
	}
	if !validHexID(cutover, 64) {
		return "", errRelayEnrollmentDenied
	}
	return cutover, nil
}
