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

const relaySharedCommunityPurpose = "shared-community-card-v1"

func (store *membershipStore) currentSharedCommunityMember(ctx context.Context, tx *sql.Tx,
	now time.Time, serverID, cutover, profileID, deviceID string) error {
	identity, _, err := store.resolveRuntimeDevice(ctx, tx, deviceID)
	if err != nil || identity.ProfileID != profileID || identity.EffectiveProfileID != profileID ||
		protectedDeviceDeparture(ctx, tx, deviceID) != nil {
		return errRelayCommonCommunityDenied
	}
	var snapshot []byte
	if tx.QueryRowContext(ctx, `SELECT snapshot FROM main.protected_policy WHERE id=1`).Scan(&snapshot) != nil {
		return errRelayCommonCommunityDenied
	}
	var state access.State
	if json.Unmarshal(snapshot, &state) != nil {
		return errRelayCommonCommunityDenied
	}
	removal := state.MemberRemovals[profileID]
	if removal.Action == "leave" || removal.BannedAt(now.UnixMilli()) {
		return errRelayCommonCommunityDenied
	}
	if !state.Members[profileID].Active {
		runtime := &protectedRuntime{store: store, serverID: serverID, cutoverDigest: cutover}
		pending, err := access.ReadPendingInviteAdmission(ctx, tx, deviceID, now.UnixMilli(),
			runtime.verifyInviteApplicant, verifyProtectedInvitationSignature, verifyProtectedPolicyDraft)
		if err != nil || pending.ProfileID != profileID || pending.DeviceID != deviceID {
			return errRelayCommonCommunityDenied
		}
	}
	return nil
}

// A consent is directional and belongs to a Friends root, not to a Relay
// credential. The Community device co-signs creation; an authorized current
// Friends device can revoke it even after Community credentials are lost.
// The stock HTTP route remains disabled until native Host and Client
// qualification; its protected writer retains this exact action contract.
type relaySharedCommunityConsentAction struct {
	Version               int    `json:"version"`
	ServerID              string `json:"serverId"`
	CutoverDigest         string `json:"cutoverDigest"`
	RelayID               string `json:"relayId"`
	GenerationID          string `json:"generationId"`
	OwnerFriendsProfileID string `json:"ownerFriendsProfileId"`
	PeerFriendsProfileID  string `json:"peerFriendsProfileId"`
	FriendsDeviceID       string `json:"friendsDeviceId"`
	FriendsRosterHead     string `json:"friendsRosterHead"`
	CommunityProfileID    string `json:"communityProfileId"`
	CommunityDeviceID     string `json:"communityDeviceId"`
	GrantID               string `json:"grantId"`
	Purpose               string `json:"purpose"`
	State                 string `json:"state"`
	Revision              int64  `json:"revision"`
	IssuedAtMS            int64  `json:"issuedAtMs"`
	ExpiresAtMS           int64  `json:"expiresAtMs"`
	FriendsSignature      string `json:"friendsSignature"`
	CommunitySignature    string `json:"communitySignature"`
}

func (action relaySharedCommunityConsentAction) frame() ([]byte, error) {
	return signatureFrame("pawtalk-shared-community-consent-v1", strconv.Itoa(action.Version), action.ServerID,
		action.CutoverDigest, action.RelayID, action.GenerationID,
		action.OwnerFriendsProfileID, action.PeerFriendsProfileID,
		action.FriendsDeviceID, action.FriendsRosterHead, action.CommunityProfileID,
		action.CommunityDeviceID, action.GrantID, action.Purpose, action.State,
		strconv.FormatInt(action.Revision, 10), strconv.FormatInt(action.IssuedAtMS, 10),
		strconv.FormatInt(action.ExpiresAtMS, 10))
}

func (action relaySharedCommunityConsentAction) digest() (string, error) {
	frame, err := action.frame()
	if err != nil {
		return "", err
	}
	bound, err := signatureFrame("pawtalk-shared-community-consent-action-v1", string(frame),
		action.FriendsSignature, action.CommunitySignature)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(bound)
	return hex.EncodeToString(hash[:]), nil
}

// Only call this from a Host PREPARE -> SQLite commit -> Host FINALIZE writer.
// The new table participates in the Host authority projection and mutation
// marker. A plain SQLite commit cannot make its consent usable by a guarded
// proof reader; it dirties the marker and closes disclosure.
func (store *membershipStore) applyPreparedSharedCommunityConsent(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, now time.Time, action relaySharedCommunityConsentAction,
) (int64, error) {
	deny := func() (int64, error) { return 0, errRelayCommonCommunityDenied }
	if store == nil || tx == nil || ctx.Err() != nil || store.protectedBinding == "" || action.Version != 1 ||
		action.Purpose != relaySharedCommunityPurpose ||
		(action.State != "active" && action.State != "revoked") ||
		action.Revision < 1 || action.Revision > relayHostSafeInteger ||
		action.IssuedAtMS > now.UnixMilli() || action.IssuedAtMS < now.Add(-time.Minute).UnixMilli() ||
		action.ExpiresAtMS <= now.UnixMilli() || action.ExpiresAtMS > now.Add(time.Minute).UnixMilli() ||
		action.ExpiresAtMS <= action.IssuedAtMS ||
		action.RelayID != scope.RelayID || action.GenerationID != scope.GenerationID ||
		action.OwnerFriendsProfileID == action.PeerFriendsProfileID {
		return deny()
	}
	if !validHexID(action.ServerID, 32) {
		return deny()
	}
	for _, id := range []string{action.CutoverDigest, action.RelayID,
		action.GenerationID, action.OwnerFriendsProfileID, action.PeerFriendsProfileID,
		action.FriendsDeviceID, action.FriendsRosterHead, action.CommunityProfileID} {
		if !validHexID(id, 64) {
			return deny()
		}
	}
	if len(action.FriendsSignature) != 86 ||
		(action.State == "active" && (!validHexID(action.CommunityDeviceID, 64) ||
			len(action.CommunitySignature) != 86 || len(action.GrantID) == 0 || len(action.GrantID) > 128)) ||
		(action.State == "revoked" && (action.CommunityDeviceID != "" || action.GrantID != "" ||
			action.CommunitySignature != "")) {
		return deny()
	}
	var serverID string
	if tx.QueryRowContext(ctx, `SELECT server_id FROM main.server_state WHERE id=1`).Scan(&serverID) != nil ||
		serverID != action.ServerID {
		return deny()
	}
	var schema int
	if tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema) != nil {
		return deny()
	}
	cutover, err := store.readProtectedRelayCutover(ctx, tx, schema, serverID)
	if err != nil || cutover != action.CutoverDigest {
		return deny()
	}
	roster, err := loadRelayRoster(ctx, tx, scope, action.OwnerFriendsProfileID)
	if err != nil || roster.quarantined || roster.head != action.FriendsRosterHead ||
		roster.proof.Record.ExpiresMS <= now.UnixMilli() {
		return deny()
	}
	frame, err := action.frame()
	if err != nil {
		return deny()
	}
	verifiedWriter := false
	for _, device := range roster.proof.Record.Devices {
		if device.DeviceID != action.FriendsDeviceID {
			continue
		}
		key, keyErr := decodeFixed(device.DeviceKey, ed25519.PublicKeySize)
		signature, signatureErr := decodeFixed(action.FriendsSignature, ed25519.SignatureSize)
		verifiedWriter = keyErr == nil && signatureErr == nil && ed25519.Verify(key, frame, signature)
		break
	}
	if !verifiedWriter {
		return deny()
	}
	if action.State == "active" {
		var profileID string
		var count int
		err = tx.QueryRowContext(ctx, `SELECT m.community_profile_id, count(*)
			FROM main.relay_admission_grants g JOIN main.relay_community_memberships m
			ON m.incarnation=g.membership_incarnation
			WHERE g.grant_id=? AND g.profile_id=? AND g.source=? AND g.revoked_at_ms IS NULL
			AND g.expires_at_ms>? AND m.community_api=3 AND m.ended_at_ms IS NULL
			GROUP BY m.community_profile_id`, action.GrantID, action.OwnerFriendsProfileID,
			relaypolicy.MembershipGrant, now.UnixMilli()).Scan(&profileID, &count)
		if err != nil || count != 1 || profileID != action.CommunityProfileID {
			return deny()
		}
		if store.currentSharedCommunityMember(ctx, tx, now, serverID, cutover,
			action.CommunityProfileID, action.CommunityDeviceID) != nil {
			return deny()
		}
		_, key, keyErr := protectedSigner(ctx, tx, action.CommunityDeviceID)
		signature, signatureErr := decodeFixed(action.CommunitySignature, ed25519.SignatureSize)
		if keyErr != nil || signatureErr != nil || !ed25519.Verify(key, frame, signature) {
			return deny()
		}
	}
	digest, err := action.digest()
	if err != nil {
		return deny()
	}
	var priorRevision int64
	var priorDigest string
	err = tx.QueryRowContext(ctx, `SELECT revision,action_digest FROM main.community_disclosure_consents
		WHERE relay_id=? AND generation_id=? AND owner_friends_profile_id=? AND peer_friends_profile_id=?
		AND community_profile_id=? AND purpose=?`, action.RelayID, action.GenerationID,
		action.OwnerFriendsProfileID, action.PeerFriendsProfileID, action.CommunityProfileID,
		action.Purpose).Scan(&priorRevision, &priorDigest)
	if err == nil && priorRevision == action.Revision && priorDigest == digest {
		return priorRevision, nil // exact durable retry
	}
	if (err != nil && !errors.Is(err, sql.ErrNoRows)) ||
		(errors.Is(err, sql.ErrNoRows) && action.Revision != 1) ||
		(err == nil && (priorRevision >= relayHostSafeInteger || action.Revision != priorRevision+1)) {
		return deny()
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO main.community_disclosure_consents
		(relay_id,generation_id,owner_friends_profile_id,peer_friends_profile_id,community_profile_id,purpose,revision,state,
		friends_device_id,friends_roster_head,grant_id,community_device_id,action_digest,updated_at_ms)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(relay_id,generation_id,owner_friends_profile_id,peer_friends_profile_id,community_profile_id,purpose)
		DO UPDATE SET revision=excluded.revision,state=excluded.state,friends_device_id=excluded.friends_device_id,
		friends_roster_head=excluded.friends_roster_head,grant_id=excluded.grant_id,
		community_device_id=excluded.community_device_id,action_digest=excluded.action_digest,
		updated_at_ms=excluded.updated_at_ms`, action.RelayID, action.GenerationID,
		action.OwnerFriendsProfileID, action.PeerFriendsProfileID,
		action.CommunityProfileID, action.Purpose, action.Revision, action.State,
		action.FriendsDeviceID, action.FriendsRosterHead, action.GrantID, action.CommunityDeviceID,
		digest, now.UnixMilli())
	if err != nil {
		return deny()
	}
	return action.Revision, nil
}

// A signed consent is acknowledged only after the independent Host guard
// finalized the exact SQLite mutation. An ordinary Community writer may keep
// operating during a Host outage, but this optional disclosure writer cannot
// turn that availability policy into a positive consent response.
func (gate *relayAuthorityGate) recordSharedCommunityConsent(ctx context.Context,
	hostScope relayCommunityAuthorityScope, action relaySharedCommunityConsentAction,
	authorize func(context.Context, *sql.Tx, relaySharedCommunityConsentAction) error,
) (int64, error) {
	deny := func() (int64, error) { return 0, errRelayCommonCommunityDenied }
	if gate == nil || gate.runtime == nil || gate.clock == nil ||
		!hostScope.valid() || authorize == nil || hostScope.ServerID != action.ServerID ||
		hostScope.CutoverDigest != action.CutoverDigest ||
		hostScope.RelayID != action.RelayID || hostScope.GenerationID != action.GenerationID ||
		gate.authority.scope.RelayID != action.RelayID ||
		gate.authority.scope.GenerationID != action.GenerationID {
		return deny()
	}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return deny()
	}
	defer release()
	tx, err := gate.authority.db.BeginTx(held, nil)
	if err != nil {
		return deny()
	}
	defer tx.Rollback()
	permit, err := access.VerifyDisclosureStrict(held, gate.authority.db, tx)
	if err != nil ||
		gate.authority.verifyHost(held, tx, gate.runtime, gate.project, observation) != nil ||
		authorize(held, tx, action) != nil {
		return deny()
	}
	if _, err := readCommunityDisclosureHead(held, tx, hostScope, true); err != nil {
		return deny()
	}
	revision, err := gate.runtime.store.applyPreparedSharedCommunityConsent(held, tx,
		gate.authority.scope, gate.clock(), action)
	if err != nil || held.Err() != nil {
		return deny()
	}
	if err := access.CommitDisclosureStrict(held, gate.authority.db, tx, permit); err != nil {
		return deny()
	}
	confirmed, err := gate.authority.db.BeginTx(held, nil)
	if err != nil {
		return deny()
	}
	defer confirmed.Rollback()
	if access.VerifyDisclosureGuarded(held, gate.authority.db, confirmed) != nil ||
		gate.authority.verifyHost(held, confirmed, gate.runtime, gate.project, observation) != nil {
		return deny()
	}
	if _, err := readCommunityDisclosureHead(held, confirmed, hostScope, true); err != nil {
		return deny()
	}
	digest, err := action.digest()
	if err != nil {
		return deny()
	}
	var committedRevision int64
	var committedDigest, committedState string
	err = confirmed.QueryRowContext(held, `SELECT revision,action_digest,state FROM main.community_disclosure_consents
		WHERE relay_id=? AND generation_id=? AND owner_friends_profile_id=? AND peer_friends_profile_id=?
		AND community_profile_id=? AND purpose=?`, action.RelayID, action.GenerationID,
		action.OwnerFriendsProfileID, action.PeerFriendsProfileID, action.CommunityProfileID,
		action.Purpose).Scan(&committedRevision, &committedDigest, &committedState)
	if err != nil || committedRevision != revision || committedDigest != digest ||
		committedState != action.State || held.Err() != nil {
		return deny()
	}
	return revision, nil
}

// An offline peer is not asked to sign the card-opening nonce. Its separately
// authorized, Host-fenced consent remains available only while this exact
// current Community, Relay grant, roster and bilateral route still qualify.
type relayCommonCommunityStoredRequest struct {
	Version        int                         `json:"version"`
	Request        relayCommonCommunityRequest `json:"request"`
	FirstRevision  int64                       `json:"firstRevision"`
	SecondRevision int64                       `json:"secondRevision"`
}

func (request relayCommonCommunityStoredRequest) digest() (string, error) {
	frame, err := request.Request.frame()
	if err != nil {
		return "", err
	}
	bound, err := signatureFrame("pawtalk-common-community-stored-request-v3", strconv.Itoa(request.Version), string(frame),
		strconv.FormatInt(request.FirstRevision, 10), strconv.FormatInt(request.SecondRevision, 10))
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(bound)
	return hex.EncodeToString(hash[:]), nil
}

type relayCommonCommunityStoredProof struct {
	Version        int                           `json:"version"`
	RequestDigest  string                        `json:"requestDigest"`
	Nonce          string                        `json:"nonce"`
	First          relayCommunityDisclosureParty `json:"first"`
	Second         relayCommunityDisclosureParty `json:"second"`
	FirstRevision  int64                         `json:"firstRevision"`
	SecondRevision int64                         `json:"secondRevision"`
	ExpiresAtMS    int64                         `json:"expiresAtMs"`
	AuthorityHead  relayCommunityAuthorityHead   `json:"authorityHead"`
}

func (proof relayCommonCommunityStoredProof) matchesRequest(request relayCommonCommunityStoredRequest) bool {
	digest, err := request.digest()
	return err == nil && request.Version == 3 && proof.Version == 3 &&
		proof.RequestDigest == digest && proof.Nonce == request.Request.Nonce &&
		proof.First == request.Request.First && proof.Second == request.Request.Second &&
		proof.FirstRevision == request.FirstRevision && proof.SecondRevision == request.SecondRevision &&
		proof.ExpiresAtMS <= request.Request.ExpiresAtMS
}

// expectedHostHead must be obtained from the independent Host runtime. The
// stock HTTP handler never calls this internal verifier until it can perform
// pinned Host observe and a protected, recipient-bound response handoff.
func (store *membershipStore) verifyStoredCommonCommunity(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, hostScope relayCommunityAuthorityScope,
	now time.Time, floor relayCommunityPolicyFloor,
	expectedHostHead relayCommunityAuthorityHead, verifyRoute relayCommonCommunityRouteVerifier,
	request relayCommonCommunityStoredRequest,
) (relayCommonCommunityStoredProof, error) {
	denied := relayCommonCommunityStoredProof{}
	base := request.Request
	if store == nil || tx == nil || ctx.Err() != nil || request.Version != 3 ||
		!expectedHostHead.valid() || verifyRoute == nil ||
		base.First.Signature != "" || base.Second.Signature != "" ||
		base.First.CommunityProfileID == base.Second.CommunityProfileID ||
		base.First.CommunityDeviceID == base.Second.CommunityDeviceID ||
		request.FirstRevision < 1 || request.SecondRevision < 1 ||
		base.First.FriendsProfileID >= base.Second.FriendsProfileID ||
		!validHexID(base.Nonce, 64) || base.ExpiresAtMS <= now.UnixMilli() ||
		base.ExpiresAtMS > now.Add(time.Minute).UnixMilli() ||
		base.RelayID != scope.RelayID || base.GenerationID != scope.GenerationID ||
		hostScope.ServerID != base.ServerID || hostScope.CutoverDigest != base.CutoverDigest ||
		hostScope.RelayID != base.RelayID || hostScope.GenerationID != base.GenerationID ||
		base.ServerID != floor.ServerID || base.CutoverDigest != floor.CutoverDigest ||
		base.PolicyRevision != floor.Revision || base.PolicyDigest != floor.Digest {
		return denied, errRelayCommonCommunityDenied
	}
	current, err := readCommunityDisclosureHead(ctx, tx, hostScope, true)
	if err != nil || current != expectedHostHead {
		return denied, errRelayCommonCommunityDenied
	}
	var serverID string
	if tx.QueryRowContext(ctx, `SELECT server_id FROM main.server_state WHERE id=1`).Scan(&serverID) != nil ||
		serverID != base.ServerID {
		return denied, errRelayCommonCommunityDenied
	}
	var schema int
	if tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema) != nil {
		return denied, errRelayCommonCommunityDenied
	}
	cutover, err := store.readProtectedRelayCutover(ctx, tx, schema, serverID)
	if err != nil || cutover != base.CutoverDigest {
		return denied, errRelayCommonCommunityDenied
	}
	policy, err := access.ReadPolicyHead(ctx, tx, nil)
	if err != nil || policy.Draft.Revision != base.PolicyRevision || policy.Digest != base.PolicyDigest {
		return denied, errRelayCommonCommunityDenied
	}
	if verifyRoute(ctx, tx, base) != nil {
		return denied, errRelayCommonCommunityDenied
	}
	deadline := base.ExpiresAtMS
	for i, party := range [2]relayCommunityDisclosureParty{base.First, base.Second} {
		for _, id := range []string{party.FriendsProfileID, party.FriendsDeviceID, party.FriendsRosterHead,
			party.CommunityProfileID, party.CommunityDeviceID} {
			if !validHexID(id, 64) {
				return denied, errRelayCommonCommunityDenied
			}
		}
		if len(party.GrantID) == 0 || len(party.GrantID) > 128 {
			return denied, errRelayCommonCommunityDenied
		}
		var state, communityDevice, consentGrant, consentDevice, consentRoster string
		var revision int64
		err := tx.QueryRowContext(ctx, `SELECT state,revision,community_device_id,grant_id,
			friends_device_id,friends_roster_head
			FROM main.community_disclosure_consents WHERE relay_id=? AND generation_id=?
			AND owner_friends_profile_id=? AND peer_friends_profile_id=? AND community_profile_id=? AND purpose=?`,
			base.RelayID, base.GenerationID,
			party.FriendsProfileID, [2]relayCommunityDisclosureParty{base.Second, base.First}[i].FriendsProfileID,
			party.CommunityProfileID, relaySharedCommunityPurpose).Scan(&state, &revision, &communityDevice,
			&consentGrant, &consentDevice, &consentRoster)
		wantRevision := request.FirstRevision
		if i == 1 {
			wantRevision = request.SecondRevision
		}
		if err != nil || state != "active" || revision != wantRevision ||
			communityDevice != party.CommunityDeviceID || consentGrant != party.GrantID ||
			consentDevice != party.FriendsDeviceID || consentRoster != party.FriendsRosterHead {
			return denied, errRelayCommonCommunityDenied
		}
		roster, err := loadRelayRoster(ctx, tx, scope, party.FriendsProfileID)
		if err != nil || roster.quarantined || roster.head != party.FriendsRosterHead ||
			roster.proof.Record.ExpiresMS <= now.UnixMilli() {
			return denied, errRelayCommonCommunityDenied
		}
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
		deadline = min(deadline, roster.proof.Record.ExpiresMS)
		var profileID string
		var count int
		err = tx.QueryRowContext(ctx, `SELECT m.community_profile_id,count(*) FROM main.relay_admission_grants g
			JOIN main.relay_community_memberships m ON m.incarnation=g.membership_incarnation
			WHERE g.grant_id=? AND g.profile_id=? AND g.source=? AND g.revoked_at_ms IS NULL
			AND g.expires_at_ms>? AND m.community_api=3 AND m.ended_at_ms IS NULL
			GROUP BY m.community_profile_id`, party.GrantID, party.FriendsProfileID,
			relaypolicy.MembershipGrant, now.UnixMilli()).Scan(&profileID, &count)
		if err != nil || count != 1 || profileID != party.CommunityProfileID {
			return denied, errRelayCommonCommunityDenied
		}
		expiry, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), party.FriendsProfileID, party.GrantID)
		if err != nil || expiry <= now.UnixMilli() {
			return denied, errRelayCommonCommunityDenied
		}
		deadline = min(deadline, expiry)
		if store.currentSharedCommunityMember(ctx, tx, now, serverID, cutover,
			party.CommunityProfileID, party.CommunityDeviceID) != nil {
			return denied, errRelayCommonCommunityDenied
		}
	}
	digest, err := request.digest()
	if err != nil {
		return denied, errRelayCommonCommunityDenied
	}
	return relayCommonCommunityStoredProof{Version: 3, RequestDigest: digest, Nonce: base.Nonce,
		First: base.First, Second: base.Second, FirstRevision: request.FirstRevision,
		SecondRevision: request.SecondRevision, ExpiresAtMS: deadline, AuthorityHead: current}, nil
}
