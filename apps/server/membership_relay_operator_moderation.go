package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayModerationOfferPath   = "/api/v3/relay/operator/profiles/moderation-offer"
	relayModerationOfferHeader = "PawTalk-Relay-Moderation-Offer"
	relayModerationOfferLimit  = 128
)

type relayModerationOffer struct {
	profileID  string
	actor      relaypolicy.RelayOperatorBinding
	assignment int64
	bearerHash [32]byte
	head       relayHostAuthorityHead
	issuedAt   time.Time
	expiresAt  time.Time
}

type relayModerationOffers struct {
	mu      sync.Mutex
	entries map[string]relayModerationOffer
}

// Capture the unique current Community binding in the departure writer,
// after its signature and moderation permission are checked. The membership
// revocation that follows ends the binding, so later lookup would be ambiguous.
func (handler *protectedRelayOperatorHTTP) captureModerationOffer(ctx context.Context, tx *sql.Tx,
	bearer string, profiles []string) relayModerationOffer {
	actor, assignment, err := handler.gate.RequireRelayOperator(ctx, tx, bearer, relayOperatorMutationScopes)
	if err != nil {
		return relayModerationOffer{}
	}
	group, err := json.Marshal(profiles)
	if err != nil {
		return relayModerationOffer{}
	}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT relay_profile_id FROM main.relay_community_memberships
		WHERE community_api=3 AND ended_at_ms IS NULL AND community_profile_id IN (SELECT value FROM json_each(?))
		LIMIT 2`, string(group))
	if err != nil {
		return relayModerationOffer{}
	}
	defer rows.Close()
	var profileID string
	if !rows.Next() || rows.Scan(&profileID) != nil || !validHexID(profileID, 64) || rows.Next() || rows.Err() != nil {
		return relayModerationOffer{}
	}
	return relayModerationOffer{profileID: profileID, actor: actor, assignment: assignment.Revision,
		bearerHash: sha256.Sum256([]byte(bearer))}
}

// An offer is issued only after the Host acknowledges the committed departure.
// It is tied to that exact successor and can be dropped on restart or expiry.
func (handler *protectedRelayOperatorHTTP) issueModerationOffer(offer relayModerationOffer, head relayHostAuthorityHead) string {
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return ""
	}
	key := hex.EncodeToString(secret[:])
	offer.head = head
	offer.issuedAt = handler.gate.clock()
	offer.expiresAt = offer.issuedAt.Add(relayOperatorIntentTTL)
	cache := &handler.moderationOffers
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.entries == nil {
		cache.entries = make(map[string]relayModerationOffer)
	}
	for key, entry := range cache.entries {
		if !offer.issuedAt.Before(entry.expiresAt) {
			delete(cache.entries, key)
		}
	}
	if len(cache.entries) >= relayModerationOfferLimit {
		return ""
	}
	cache.entries[key] = offer
	return key
}

func (handler *protectedRelayOperatorHTTP) resolveModerationOffer(r *http.Request) (relayOperatorProfileStatus, error) {
	var key string
	if err := decodeRelayEnrollmentObject(r.Body, map[string]any{"offer": &key}); err != nil {
		return relayOperatorProfileStatus{}, err
	}
	if !validHexID(key, 64) {
		return relayOperatorProfileStatus{}, memberError(http.StatusBadRequest, "INVALID_JSON")
	}
	bearer := memberBearer(r)
	cache := &handler.moderationOffers
	cache.mu.Lock()
	offer, ok := cache.entries[key]
	cache.mu.Unlock()
	if !ok || offer.bearerHash != sha256.Sum256([]byte(bearer)) {
		return relayOperatorProfileStatus{}, errRelayOperatorDenied
	}
	gate := handler.gate
	fence := gate.runtime.store.relayEffectFence()
	if !fence.TryLock() {
		return relayOperatorProfileStatus{}, errRelayHostObservationDenied
	}
	held, observation, release, err := gate.holdCurrentFenced(r.Context(), fence.Unlock)
	if err != nil {
		return relayOperatorProfileStatus{}, err
	}
	defer release()
	result := relayOperatorProfileStatus{Head: observation.head, ProfileID: offer.profileID}
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if observation.head != offer.head {
			return errRelayOperatorDenied
		}
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		actor, assignment, err := gate.RequireRelayOperator(ctx, tx, bearer, relayOperatorMutationScopes)
		now := gate.clock()
		if err != nil || actor != offer.actor || assignment.Revision != offer.assignment || now.Before(offer.issuedAt) || !now.Before(offer.expiresAt) {
			return errRelayOperatorDenied
		}
		status, err := relaypolicy.ReadProfileBan(ctx, tx, offer.profileID)
		if err != nil || status.Banned || status.Revision < 0 || status.Revision > relayHostSafeInteger {
			return errRelayOperatorDenied
		}
		result.BanRevision = status.Revision
		return nil
	})
	if err != nil {
		return relayOperatorProfileStatus{}, err
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if _, ok := cache.entries[key]; !ok {
		return relayOperatorProfileStatus{}, errRelayOperatorDenied
	}
	delete(cache.entries, key)
	return result, nil
}
