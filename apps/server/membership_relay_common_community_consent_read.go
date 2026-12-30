package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"pawtalk/server/internal/access"
)

// A read is bound to the exact owner and consent key. It never accepts a
// friendship episode, and it cannot use a restored SQLite row as authority.
type relaySharedCommunityConsentQuery struct {
	Version               int    `json:"version"`
	ServerID              string `json:"serverId"`
	CutoverDigest         string `json:"cutoverDigest"`
	RelayID               string `json:"relayId"`
	GenerationID          string `json:"generationId"`
	OwnerFriendsProfileID string `json:"ownerFriendsProfileId"`
	PeerFriendsProfileID  string `json:"peerFriendsProfileId"`
	CommunityProfileID    string `json:"communityProfileId"`
	Purpose               string `json:"purpose"`
	FriendsDeviceID       string `json:"friendsDeviceId"`
	FriendsRosterHead     string `json:"friendsRosterHead"`
	Nonce                 string `json:"nonce"`
	ExpiresAtMS           int64  `json:"expiresAtMs"`
}

func decodeRelaySharedCommunityConsentQuery(raw json.RawMessage) (relaySharedCommunityConsentQuery, error) {
	var denied relaySharedCommunityConsentQuery
	_, err := decodeRelayDenyPolicyObject(raw, "version", "serverId", "cutoverDigest", "relayId",
		"generationId", "ownerFriendsProfileId", "peerFriendsProfileId", "communityProfileId",
		"purpose", "friendsDeviceId", "friendsRosterHead", "nonce", "expiresAtMs")
	if err != nil || json.Unmarshal(raw, &denied) != nil || denied.Version != 1 ||
		denied.Purpose != relaySharedCommunityPurpose {
		return relaySharedCommunityConsentQuery{}, errRelayCommonCommunityDenied
	}
	return denied, nil
}

func (query relaySharedCommunityConsentQuery) digest(now time.Time) (string, error) {
	if query.Version != 1 || query.Purpose != relaySharedCommunityPurpose ||
		query.OwnerFriendsProfileID == query.PeerFriendsProfileID ||
		query.ExpiresAtMS <= now.UnixMilli() || query.ExpiresAtMS > now.Add(5*time.Second).UnixMilli() ||
		!validHexID(query.ServerID, 32) {
		return "", errRelayCommonCommunityDenied
	}
	for _, value := range []string{query.CutoverDigest, query.RelayID, query.GenerationID,
		query.OwnerFriendsProfileID, query.PeerFriendsProfileID, query.CommunityProfileID,
		query.FriendsDeviceID, query.FriendsRosterHead, query.Nonce} {
		if !validHexID(value, 64) {
			return "", errRelayCommonCommunityDenied
		}
	}
	frame, err := signatureFrame("pawtalk-shared-community-consent-read-v1",
		strconv.Itoa(query.Version), query.ServerID, query.CutoverDigest, query.RelayID,
		query.GenerationID, query.OwnerFriendsProfileID, query.PeerFriendsProfileID,
		query.CommunityProfileID, query.Purpose, query.FriendsDeviceID,
		query.FriendsRosterHead, query.Nonce, strconv.FormatInt(query.ExpiresAtMS, 10))
	if err != nil {
		return "", errRelayCommonCommunityDenied
	}
	hash := sha256.Sum256(frame)
	return hex.EncodeToString(hash[:]), nil
}

func (artifact relayCommunityClientAttestation) bindsConsentRead(scope relayCommunityAuthorityScope,
	head relayCommunityAuthorityHead, digest string, query relaySharedCommunityConsentQuery, now time.Time) bool {
	return artifact.Schema == 1 && artifact.Scope == scope && artifact.Head == head &&
		artifact.RequestDigest == digest && artifact.ProofNonce == query.Nonce &&
		validHexID(artifact.IssuerKeyID, 64) && len(artifact.Signature) == 86 &&
		artifact.ExpiresAtMS > now.UnixMilli() && artifact.ExpiresAtMS <= query.ExpiresAtMS &&
		artifact.ExpiresAtMS <= now.Add(5*time.Second).UnixMilli()
}

type relaySharedCommunityConsentReadReply struct {
	Found           bool                            `json:"found"`
	Revision        int64                           `json:"revision,omitempty"`
	State           string                          `json:"state,omitempty"`
	ActionDigest    string                          `json:"actionDigest,omitempty"`
	AuthorityHead   relayCommunityAuthorityHead     `json:"authorityHead"`
	HostAttestation relayCommunityClientAttestation `json:"hostAttestation"`
}

// The Host signs a commitment to the exact returned row as well as the
// query. Otherwise the same attestation could accompany contradictory read
// responses under one authority head.
func (result relaySharedCommunityConsentReadReply) digest(queryDigest string) (string, error) {
	if !validHexID(queryDigest, 64) {
		return "", errRelayCommonCommunityDenied
	}
	found, revision, state, actionDigest := "absent", "0", "-", "-"
	if result.Found {
		if result.Revision < 1 || result.Revision > relayHostSafeInteger ||
			(result.State != "active" && result.State != "revoked") ||
			!validHexID(result.ActionDigest, 64) {
			return "", errRelayCommonCommunityDenied
		}
		found, revision, state, actionDigest = "present", strconv.FormatInt(result.Revision, 10),
			result.State, result.ActionDigest
	} else if result.Revision != 0 || result.State != "" || result.ActionDigest != "" {
		return "", errRelayCommonCommunityDenied
	}
	frame, err := signatureFrame("pawtalk-shared-community-consent-read-result-v1",
		queryDigest, found, revision, state, actionDigest)
	if err != nil {
		return "", errRelayCommonCommunityDenied
	}
	hash := sha256.Sum256(frame)
	return hex.EncodeToString(hash[:]), nil
}

func (mailbox relayDeviceMailbox) readSharedCommunityConsentHTTP(ctx context.Context,
	controller *http.ResponseController, query relaySharedCommunityConsentQuery, binding [32]byte,
	credential string, reply func(any) error) error {
	if !mailbox.commonCommunityV3Ready() || binding == [32]byte{} || controller == nil || reply == nil {
		return errRelayCommonCommunityDenied
	}
	gate := mailbox.gate
	now := gate.clock()
	queryDigest, err := query.digest(now)
	if err != nil {
		return errRelayCommonCommunityDenied
	}
	scope := relayCommunityAuthorityScope{Project: gate.project, ServerID: query.ServerID,
		CutoverDigest: query.CutoverDigest, RelayID: query.RelayID, GenerationID: query.GenerationID}
	if !scope.valid() || gate.authority.scope.RelayID != query.RelayID ||
		gate.authority.scope.GenerationID != query.GenerationID {
		return errRelayCommonCommunityDenied
	}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return errRelayCommonCommunityDenied
	}
	defer release()
	tx, err := gate.authority.db.BeginTx(held, nil)
	if err != nil {
		return errRelayCommonCommunityDenied
	}
	defer tx.Rollback()
	if access.VerifyDisclosureGuarded(held, gate.authority.db, tx) != nil ||
		gate.authority.verifyHost(held, tx, gate.runtime, gate.project, observation) != nil {
		return errRelayCommonCommunityDenied
	}
	session, err := gate.runtime.resolveAuthorized(held, tx, credential, binding, relayDirectReceive)
	if err != nil || session.Claim.ProfileID != query.OwnerFriendsProfileID ||
		session.Claim.DeviceID != query.FriendsDeviceID ||
		session.Claim.RosterHead != query.FriendsRosterHead {
		return errRelayCommonCommunityDenied
	}
	result := relaySharedCommunityConsentReadReply{}
	err = tx.QueryRowContext(held, `SELECT revision,state,action_digest FROM main.community_disclosure_consents
		WHERE relay_id=? AND generation_id=? AND owner_friends_profile_id=? AND peer_friends_profile_id=?
		AND community_profile_id=? AND purpose=?`, query.RelayID, query.GenerationID,
		query.OwnerFriendsProfileID, query.PeerFriendsProfileID, query.CommunityProfileID,
		query.Purpose).Scan(&result.Revision, &result.State, &result.ActionDigest)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return errRelayCommonCommunityDenied
	}
	result.Found = err == nil
	readDigest, err := result.digest(queryDigest)
	if err != nil {
		return errRelayCommonCommunityDenied
	}
	var artifact relayCommunityClientAttestation
	head, err := observeCommunityDisclosureHeld(held, tx, scope, readDigest, query.Nonce,
		func(ctx context.Context, current relayCommunityAuthorityHead, requestDigest, nonce string) error {
			var exchangeErr error
			artifact, exchangeErr = mailbox.commonCommunityHostObserve(ctx, current, requestDigest,
				nonce, query.ExpiresAtMS)
			return exchangeErr
		})
	if err != nil || !artifact.bindsConsentRead(scope, head, readDigest, query, gate.clock()) ||
		!artifact.verifySignature(mailbox.commonCommunityHostKey) ||
		gate.authority.verifyHost(held, tx, gate.runtime, gate.project, observation) != nil {
		return errRelayCommonCommunityDenied
	}
	result.AuthorityHead, result.HostAttestation = head, artifact
	return relayMailboxHandoff(held, controller, func() error { return reply(result) })
}
