package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"

	"pawtalk/server/internal/relaypolicy"
)

type relayOperatorProfileDetails struct {
	Head             relayHostAuthorityHead `json:"head"`
	ProfileID        string                 `json:"profileId"`
	ObservedAtMS     int64                  `json:"observedAtMs"`
	DeviceCount      *int                   `json:"deviceCount,omitempty"`
	Connections      *int64                 `json:"connections,omitempty"`
	LastActivityAtMS int64                  `json:"lastActivityAtMs,omitempty"`
}

func (handler *protectedRelayOperatorHTTP) profileDetails(r *http.Request) (relayOperatorProfileDetails, error) {
	var profileID string
	if err := decodeRelayEnrollmentObject(r.Body, map[string]any{"profileId": &profileID}); err != nil {
		return relayOperatorProfileDetails{}, err
	}
	if !validHexID(profileID, 64) {
		return relayOperatorProfileDetails{}, memberError(http.StatusBadRequest, "INVALID_JSON")
	}
	gate := handler.gate
	fence := gate.runtime.store.relayEffectFence()
	if !fence.TryLock() {
		return relayOperatorProfileDetails{}, errRelayHostObservationDenied
	}
	held, observation, release, err := gate.holdCurrentFenced(r.Context(), fence.Unlock)
	if err != nil {
		return relayOperatorProfileDetails{}, err
	}
	defer release()
	result := relayOperatorProfileDetails{Head: observation.head, ProfileID: profileID, ObservedAtMS: gate.clock().UnixMilli()}
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		if _, _, err := gate.RequireRelayOperator(ctx, tx, memberBearer(r), relayOperatorReadScopes); err != nil {
			return err
		}
		activity, err := relaypolicy.ReadGrantedProfileActivity(ctx, tx, gate.authority.scope, result.ObservedAtMS, profileID, gate.grantActivity != nil)
		if err != nil {
			if errors.Is(err, relaypolicy.ErrGrantNotFound) {
				return errRelayOperatorDenied
			}
			return err
		}
		result.LastActivityAtMS = activity
		roster, err := loadRelayRoster(ctx, tx, gate.authority.scope, profileID)
		switch {
		case err == nil:
			if !roster.quarantined && roster.proof.Record.ExpiresMS > result.ObservedAtMS {
				result.DeviceCount = new(len(roster.proof.Record.Devices))
			}
		case errors.Is(err, sql.ErrNoRows), errors.Is(err, errRelayRosterDenied):
		default:
			return err
		}
		sample, cancel := context.WithTimeout(ctx, relayRuntimeStatusSessionLimit)
		defer cancel()
		if count, err := gate.runtime.sampleAuthorizedSessions(sample, tx, profileID); err == nil {
			result.Connections = new(count.Value)
		}
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
	})
	return result, err
}
