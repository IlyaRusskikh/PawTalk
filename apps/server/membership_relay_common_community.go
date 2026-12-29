package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"pawtalk/server/internal/access"
	"pawtalk/server/internal/relaypolicy"
)

var errRelayCommonCommunityDenied = errors.New("common Community disclosure denied")

// The floor must come from an authority outside the restored Community database.
// A database-local policy head alone cannot detect a rollback after restore.
type relayCommunityPolicyFloor struct {
	ServerID, CutoverDigest string
	Revision                int64
	Digest                  string
}

// Original friendship evidence and the accepted episode remain on Clients.
// The Relay verifies only current bilateral transport permission; the Client
// must not display this proof without its own current friendship check.
type relayCommonCommunityRouteVerifier func(context.Context, *sql.Tx, relayCommonCommunityRequest) error

type relayCommunityDisclosureParty struct {
	FriendsProfileID   string `json:"friendsProfileId"`
	FriendsDeviceID    string `json:"friendsDeviceId"`
	FriendsRosterHead  string `json:"friendsRosterHead"`
	GrantID            string `json:"grantId"`
	CommunityProfileID string `json:"communityProfileId"`
	CommunityDeviceID  string `json:"communityDeviceId"`
	Signature          string `json:"signature"`
}

// The two signatures approve one exact audience and pair. A Relay grant is only
// a prerequisite for this proof; it never authorizes disclosure by itself.
type relayCommonCommunityRequest struct {
	ServerID       string                        `json:"serverId"`
	CutoverDigest  string                        `json:"cutoverDigest"`
	RelayID        string                        `json:"relayId"`
	GenerationID   string                        `json:"generationId"`
	PolicyRevision int64                         `json:"policyRevision"`
	PolicyDigest   string                        `json:"policyDigest"`
	Nonce          string                        `json:"nonce"`
	ExpiresAtMS    int64                         `json:"expiresAtMs"`
	First          relayCommunityDisclosureParty `json:"first"`
	Second         relayCommunityDisclosureParty `json:"second"`
}

type relayCommonCommunityProof struct {
	ServerID       string                        `json:"serverId"`
	CutoverDigest  string                        `json:"cutoverDigest"`
	PolicyRevision int64                         `json:"policyRevision"`
	PolicyDigest   string                        `json:"policyDigest"`
	RequestDigest  string                        `json:"requestDigest"`
	Nonce          string                        `json:"nonce"`
	First          relayCommunityDisclosureParty `json:"first"`
	Second         relayCommunityDisclosureParty `json:"second"`
	ExpiresAtMS    int64                         `json:"expiresAtMs"`
}

// Consumers compare the complete request before using the disclosed identity.
func (proof relayCommonCommunityProof) matchesRequest(request relayCommonCommunityRequest) bool {
	digest, err := request.digest()
	if err != nil {
		return false
	}
	first, second := request.First, request.Second
	first.Signature, second.Signature = "", ""
	return proof.ServerID == request.ServerID && proof.CutoverDigest == request.CutoverDigest &&
		proof.PolicyRevision == request.PolicyRevision && proof.PolicyDigest == request.PolicyDigest &&
		proof.Nonce == request.Nonce && proof.RequestDigest == digest &&
		proof.First == first && proof.Second == second && proof.ExpiresAtMS <= request.ExpiresAtMS
}

// A missing independent policy witness closes the disclosure path. The Host
// observation and the Community policy witness have different jobs: the former
// fences Relay operations, while the latter detects Community rollback.
func (gate *relayAuthorityGate) commonCommunityProof(ctx context.Context,
	witness func(context.Context) (relayCommunityPolicyFloor, error),
	verifyRoute relayCommonCommunityRouteVerifier, request relayCommonCommunityRequest,
) (relayCommonCommunityProof, error) {
	return gate.commonCommunityProofWithAuthentication(ctx, witness, verifyRoute, request, nil, nil, nil)
}

func (gate *relayAuthorityGate) commonCommunityProofWithAuthentication(ctx context.Context,
	witness func(context.Context) (relayCommunityPolicyFloor, error),
	verifyRoute relayCommonCommunityRouteVerifier, request relayCommonCommunityRequest,
	authenticate func(context.Context, *sql.Tx) error,
	observe func(context.Context, *sql.Tx, relayCommonCommunityProof) (relayCommunityClientAttestation, error),
	handoff func(context.Context, relayCommonCommunityProof, relayCommunityClientAttestation) error,
) (relayCommonCommunityProof, error) {
	denied := relayCommonCommunityProof{}
	if gate == nil || gate.runtime == nil || gate.clock == nil || witness == nil || verifyRoute == nil ||
		(handoff != nil && observe == nil) {
		return denied, errRelayCommonCommunityDenied
	}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return denied, errRelayCommonCommunityDenied
	}
	defer release()
	var proof relayCommonCommunityProof
	var attestation relayCommunityClientAttestation
	// The membership database uses an immediate SQLite writer transaction.
	// Retain it through the bounded response handoff so an ordinary Community
	// writer cannot change membership after verification but before disclosure.
	tx, err := gate.authority.db.BeginTx(held, nil)
	if err != nil {
		return denied, errRelayCommonCommunityDenied
	}
	defer tx.Rollback()
	err = func(ctx context.Context) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		if authenticate != nil {
			if err := authenticate(ctx, tx); err != nil {
				return err
			}
		}
		if err := verifyRoute(ctx, tx, request); err != nil {
			return err
		}
		floor, err := witness(ctx)
		if err != nil {
			return err
		}
		proof, err = gate.runtime.store.verifyRelayCommonCommunity(ctx, tx, gate.authority.scope, gate.clock(), floor, request)
		if err != nil {
			return err
		}
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		if observe != nil {
			attestation, err = observe(ctx, tx, proof)
			if err != nil {
				return err
			}
			return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
		}
		return nil
	}(held)
	if err != nil || held.Err() != nil || gate.clock().UnixMilli() >= proof.ExpiresAtMS {
		return denied, errRelayCommonCommunityDenied
	}
	if handoff != nil && handoff(held, proof, attestation) != nil {
		return denied, errRelayCommonCommunityDenied
	}
	return proof, nil
}

func (request relayCommonCommunityRequest) frame() ([]byte, error) {
	return signatureFrame("pawtalk-common-community-disclosure-v2",
		request.ServerID, request.CutoverDigest, request.RelayID, request.GenerationID,
		strconv.FormatInt(request.PolicyRevision, 10), request.PolicyDigest, request.Nonce,
		strconv.FormatInt(request.ExpiresAtMS, 10),
		request.First.FriendsProfileID, request.First.FriendsDeviceID, request.First.FriendsRosterHead, request.First.GrantID,
		request.First.CommunityProfileID, request.First.CommunityDeviceID,
		request.Second.FriendsProfileID, request.Second.FriendsDeviceID, request.Second.FriendsRosterHead, request.Second.GrantID,
		request.Second.CommunityProfileID, request.Second.CommunityDeviceID)
}

func (request relayCommonCommunityRequest) digest() (string, error) {
	frame, err := request.frame()
	if err != nil {
		return "", err
	}
	bound, err := signatureFrame("pawtalk-common-community-proof-request-v2", string(frame),
		request.First.Signature, request.Second.Signature)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(bound)
	return hex.EncodeToString(hash[:]), nil
}

// verifyRelayCommonCommunity runs under the existing Host-gated authority
// transaction. The caller must obtain floor independently of the SQLite backup
// and verifyHost in the same transaction before handing any result to a client.
func (store *membershipStore) verifyRelayCommonCommunity(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, now time.Time, floor relayCommunityPolicyFloor,
	request relayCommonCommunityRequest,
) (relayCommonCommunityProof, error) {
	denied := relayCommonCommunityProof{}
	// An older floor is insufficient even when its digest is present in the
	// restored database. The independent authority must witness this exact
	// current head before a disclosure can proceed.
	if store == nil || tx == nil || floor.Revision < 1 || request.PolicyRevision != floor.Revision ||
		request.PolicyDigest != floor.Digest ||
		!validHexID(request.ServerID, 32) || !validHexID(request.CutoverDigest, 64) ||
		!validHexID(request.RelayID, 64) || !validHexID(request.GenerationID, 64) ||
		!validHexID(request.PolicyDigest, 64) || !validHexID(floor.Digest, 64) ||
		!validHexID(request.Nonce, 64) || request.ExpiresAtMS <= now.UnixMilli() ||
		request.ExpiresAtMS > now.Add(time.Minute).UnixMilli() ||
		floor.ServerID != request.ServerID || floor.CutoverDigest != request.CutoverDigest ||
		scope.RelayID != request.RelayID || scope.GenerationID != request.GenerationID ||
		request.First.FriendsProfileID >= request.Second.FriendsProfileID {
		return denied, errRelayCommonCommunityDenied
	}
	for _, party := range [2]relayCommunityDisclosureParty{request.First, request.Second} {
		for _, id := range []string{party.FriendsProfileID, party.FriendsDeviceID, party.FriendsRosterHead,
			party.CommunityProfileID, party.CommunityDeviceID} {
			if !validHexID(id, 64) {
				return denied, errRelayCommonCommunityDenied
			}
		}
		if len(party.GrantID) == 0 || len(party.GrantID) > 128 || len(party.Signature) != 86 {
			return denied, errRelayCommonCommunityDenied
		}
	}
	if request.First.CommunityProfileID == request.Second.CommunityProfileID ||
		request.First.CommunityDeviceID == request.Second.CommunityDeviceID ||
		store.protectedBinding == "" {
		return denied, errRelayCommonCommunityDenied
	}
	var serverID string
	if tx.QueryRowContext(ctx, `SELECT server_id FROM main.server_state WHERE id=1`).Scan(&serverID) != nil ||
		serverID != request.ServerID {
		return denied, errRelayCommonCommunityDenied
	}
	var schema int
	if tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema) != nil {
		return denied, errRelayCommonCommunityDenied
	}
	cutover, err := store.readProtectedRelayCutover(ctx, tx, schema, serverID)
	if err != nil || cutover != request.CutoverDigest {
		return denied, errRelayCommonCommunityDenied
	}
	head, err := access.ReadPolicyHead(ctx, tx, nil)
	if err != nil || head.Draft.Revision != request.PolicyRevision ||
		head.Digest != request.PolicyDigest {
		return denied, errRelayCommonCommunityDenied
	}
	var pinned string
	if tx.QueryRowContext(ctx, `SELECT digest FROM main.protected_policy_proofs WHERE revision=?`, floor.Revision).Scan(&pinned) != nil ||
		pinned != floor.Digest {
		return denied, errRelayCommonCommunityDenied
	}
	frame, err := request.frame()
	if err != nil {
		return denied, errRelayCommonCommunityDenied
	}
	deadline := request.ExpiresAtMS
	for _, party := range [2]relayCommunityDisclosureParty{request.First, request.Second} {
		roster, err := loadRelayRoster(ctx, tx, scope, party.FriendsProfileID)
		if err != nil || roster.quarantined || roster.head != party.FriendsRosterHead ||
			roster.proof.Record.ExpiresMS <= now.UnixMilli() {
			return denied, errRelayCommonCommunityDenied
		}
		deadline = min(deadline, roster.proof.Record.ExpiresMS)
		found := false
		for _, device := range roster.proof.Record.Devices {
			if device.DeviceID == party.FriendsDeviceID {
				found = true
				break
			}
		}
		if !found {
			return denied, errRelayCommonCommunityDenied
		}
		var profileID string
		var count int
		err = tx.QueryRowContext(ctx, `SELECT m.community_profile_id, count(*)
			FROM main.relay_admission_grants g JOIN main.relay_community_memberships m
			ON m.incarnation=g.membership_incarnation
			WHERE g.grant_id=? AND g.profile_id=? AND g.source=? AND g.revoked_at_ms IS NULL
			AND g.expires_at_ms>? AND m.community_api=3 AND m.ended_at_ms IS NULL
			GROUP BY m.community_profile_id`, party.GrantID, party.FriendsProfileID,
			relaypolicy.MembershipGrant, now.UnixMilli()).Scan(&profileID, &count)
		if err != nil || count != 1 || profileID != party.CommunityProfileID {
			return denied, errRelayCommonCommunityDenied
		}
		grantExpiry, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), party.FriendsProfileID, party.GrantID)
		if err != nil || grantExpiry <= now.UnixMilli() {
			return denied, errRelayCommonCommunityDenied
		}
		deadline = min(deadline, grantExpiry)
		identity, _, err := store.resolveRuntimeDevice(ctx, tx, party.CommunityDeviceID)
		if err != nil || identity.ProfileID != party.CommunityProfileID || identity.EffectiveProfileID != party.CommunityProfileID {
			return denied, errRelayCommonCommunityDenied
		}
		var snapshot []byte
		if tx.QueryRowContext(ctx, `SELECT snapshot FROM main.protected_policy WHERE id=1`).Scan(&snapshot) != nil {
			return denied, errRelayCommonCommunityDenied
		}
		var state access.State
		if json.Unmarshal(snapshot, &state) != nil || protectedDeviceDeparture(ctx, tx, party.CommunityDeviceID) != nil {
			return denied, errRelayCommonCommunityDenied
		}
		removal := state.MemberRemovals[identity.EffectiveProfileID]
		if removal.Action == "leave" || removal.BannedAt(now.UnixMilli()) {
			return denied, errRelayCommonCommunityDenied
		}
		if !state.Members[identity.EffectiveProfileID].Active {
			// An invited member may use the room before a policy transition
			// promotes the admission. Verify its stored signed admission;
			// PolicyDevice authority is neither required nor granted here.
			runtime := &protectedRuntime{store: store, serverID: serverID, cutoverDigest: cutover}
			pending, err := access.ReadPendingInviteAdmission(ctx, tx, party.CommunityDeviceID, now.UnixMilli(),
				runtime.verifyInviteApplicant, verifyProtectedInvitationSignature, verifyProtectedPolicyDraft)
			if err != nil || pending.ProfileID != identity.ProfileID || pending.DeviceID != identity.DeviceID {
				return denied, errRelayCommonCommunityDenied
			}
		}
		_, key, err := protectedSigner(ctx, tx, party.CommunityDeviceID)
		signature, signatureErr := decodeFixed(party.Signature, ed25519.SignatureSize)
		if err != nil || signatureErr != nil || !ed25519.Verify(key, frame, signature) {
			return denied, errRelayCommonCommunityDenied
		}
	}
	digest, err := request.digest()
	if err != nil {
		return denied, errRelayCommonCommunityDenied
	}
	first, second := request.First, request.Second
	first.Signature, second.Signature = "", ""
	return relayCommonCommunityProof{ServerID: serverID, CutoverDigest: cutover,
		PolicyRevision: head.Draft.Revision, PolicyDigest: request.PolicyDigest,
		RequestDigest: digest, Nonce: request.Nonce,
		First: first, Second: second, ExpiresAtMS: deadline}, nil
}
