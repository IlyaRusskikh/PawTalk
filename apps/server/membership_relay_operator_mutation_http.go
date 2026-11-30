package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"net/http"
	"strconv"

	"pawtalk/server/internal/relaypolicy"
)

type relayOperatorMutationRequest struct {
	serverID  string
	actor     relaypolicy.RelayOperatorBinding
	intent    relayOperatorMutationIntent
	untilMS   int64
	signature string
}

func (request relayOperatorMutationRequest) frame() ([]byte, error) {
	intent := request.intent
	if !validHexID(request.serverID, 32) || !validHexID(request.actor.CutoverDigest, 64) ||
		!validHexID(request.actor.OriginalProfileID, 64) || !validHexID(request.actor.EffectiveProfileID, 64) ||
		!validHexID(request.actor.DeviceID, 64) || !validHexID(request.actor.Room.RelayID, 64) ||
		!validHexID(request.actor.Room.GenerationID, 64) || !validHexID(intent.operation, 64) ||
		!validHexID(intent.profile, 64) || !intent.expectedHead.valid() || request.untilMS <= 0 || request.untilMS > relayHostSafeInteger {
		return nil, errRelayHostObservationDenied
	}
	fields := []string{"", request.serverID, request.actor.CutoverDigest, request.actor.Room.RelayID, request.actor.Room.GenerationID,
		request.actor.OriginalProfileID, request.actor.EffectiveProfileID, request.actor.DeviceID,
		intent.expectedHead.Operation, intent.expectedHead.Digest, strconv.FormatInt(intent.expectedHead.Revision, 10),
		intent.operation, intent.profile}
	switch intent.kind {
	case relayOperatorIssueGrant, relayOperatorRevokeGrant:
		if len(intent.grant) == 0 || len(intent.grant) > 128 || intent.expiresMS <= 0 || intent.expiresMS > relayHostSafeInteger {
			return nil, errRelayHostObservationDenied
		}
		fields[0] = "pawtalk-protected-relay-grant-revoke-v1"
		if intent.kind == relayOperatorIssueGrant {
			if !validHexID(intent.grant, 64) {
				return nil, errRelayHostObservationDenied
			}
			fields[0] = "pawtalk-protected-relay-grant-issue-v1"
		}
		fields = append(fields, intent.grant, strconv.FormatInt(intent.expiresMS, 10))
	case relayOperatorSetBan:
		if intent.banRevision < 0 || intent.banRevision >= relayHostSafeInteger {
			return nil, errRelayHostObservationDenied
		}
		fields[0] = "pawtalk-protected-relay-profile-ban-v1"
		fields = append(fields, strconv.FormatInt(intent.banRevision, 10), strconv.FormatBool(intent.banned))
	default:
		return nil, errRelayHostObservationDenied
	}
	return signatureFrame(append(fields, strconv.FormatInt(request.untilMS, 10))...)
}

func (handler *protectedRelayOperatorHTTP) mutate(r *http.Request, kind relayOperatorMutation) (relayHostAuthorityHead, error) {
	var request relayOperatorMutationRequest
	intent := &request.intent
	intent.kind = kind
	fields := map[string]any{
		"serverId": &request.serverID, "cutoverDigest": &request.actor.CutoverDigest,
		"relayId": &request.actor.Room.RelayID, "generationId": &request.actor.Room.GenerationID,
		"originalProfileId": &request.actor.OriginalProfileID, "effectiveProfileId": &request.actor.EffectiveProfileID,
		"deviceId": &request.actor.DeviceID, "headRevision": &intent.expectedHead.Revision, "headOperation": &intent.expectedHead.Operation,
		"headDigest": &intent.expectedHead.Digest, "operationId": &intent.operation, "profileId": &intent.profile,
		"validUntilMs": &request.untilMS, "signature": &request.signature,
	}
	var revision *int64
	var banned *bool
	switch kind {
	case relayOperatorIssueGrant:
		fields["grantId"], fields["expiresAtMs"] = &intent.grant, &intent.expiresMS
	case relayOperatorRevokeGrant:
		fields["grantId"], fields["expectedExpiresAtMs"] = &intent.grant, &intent.expiresMS
	case relayOperatorSetBan:
		fields["expectedBanRevision"], fields["banned"] = &revision, &banned
	default:
		return relayHostAuthorityHead{}, errRelayHostObservationDenied
	}
	if err := decodeRelayEnrollmentObject(r.Body, fields); err != nil {
		return relayHostAuthorityHead{}, err
	}
	if kind == relayOperatorSetBan {
		if revision == nil || banned == nil {
			return relayHostAuthorityHead{}, memberError(http.StatusBadRequest, "INVALID_JSON")
		}
		intent.banRevision, intent.banned = *revision, *banned
	}
	frame, err := request.frame()
	if err != nil || len(request.signature) != 86 {
		return relayHostAuthorityHead{}, errRelayHostObservationDenied
	}
	signature, err := decodeFixed(request.signature, ed25519.SignatureSize)
	if err != nil {
		return relayHostAuthorityHead{}, errRelayHostObservationDenied
	}
	intent.scope = request.actor.Room
	bearer := memberBearer(r)
	authorize := func(ctx context.Context, tx *sql.Tx) error {
		binding, _, err := handler.gate.RequireRelayOperator(ctx, tx, bearer, relayOperatorMutationScopes)
		if err != nil {
			return err
		}
		now := handler.gate.clock().UnixMilli()
		if request.actor != binding || request.serverID != handler.community.serverID ||
			now >= request.untilMS || request.untilMS-now > relayOperatorIntentTTL.Milliseconds() {
			return errRelayHostObservationDenied
		}
		serverID, key, err := protectedSigner(ctx, tx, binding.DeviceID)
		if err != nil || serverID != request.serverID || !ed25519.Verify(key, frame, signature) {
			return errRelayHostObservationDenied
		}
		return nil
	}
	head, err := handler.gate.changeRelayOperatorAuthority(r.Context(), *intent, authorize)
	switch {
	case errors.Is(err, errRelayOperatorHeadChanged):
		err = memberError(http.StatusConflict, "RELAY_OPERATOR_HEAD_CHANGED")
	case errors.Is(err, relaypolicy.ErrGrantExists), errors.Is(err, relaypolicy.ErrGrantExpiryChanged), errors.Is(err, relaypolicy.ErrGrantNotFound):
		err = memberError(http.StatusConflict, "RELAY_GRANT_CHANGED")
	case errors.Is(err, relaypolicy.ErrRelayProfileBanChanged):
		err = memberError(http.StatusConflict, "RELAY_PROFILE_BAN_CHANGED")
	case errors.Is(err, relaypolicy.ErrRelayProfileBanned):
		err = memberError(http.StatusForbidden, "RELAY_PROFILE_BANNED")
	case errors.Is(err, errRelayIngressPaused), errors.Is(err, errRelayResourcePressure):
		err = memberError(http.StatusServiceUnavailable, "RELAY_UNAVAILABLE")
	case errors.Is(err, relaypolicy.ErrProfileLimit), errors.Is(err, relaypolicy.ErrExternalLimit),
		errors.Is(err, relaypolicy.ErrProfileGrantLimit), errors.Is(err, relaypolicy.ErrStoredGrantLimit):
		err = memberError(http.StatusTooManyRequests, "RELAY_GRANT_CAPACITY")
	case errors.Is(err, relaypolicy.ErrGrantLifetime), errors.Is(err, relaypolicy.ErrInvalidGrant):
		err = memberError(http.StatusBadRequest, "RELAY_GRANT_ISSUE_INVALID")
	}
	return head, err
}

type relayOperatorProfileStatus struct {
	Head        relayHostAuthorityHead `json:"head"`
	ProfileID   string                 `json:"profileId"`
	BanRevision int64                  `json:"banRevision"`
	Banned      bool                   `json:"banned"`
}

func (handler *protectedRelayOperatorHTTP) profileStatus(r *http.Request) (relayOperatorProfileStatus, error) {
	var profile string
	if err := decodeRelayEnrollmentObject(r.Body, map[string]any{"profileId": &profile}); err != nil {
		return relayOperatorProfileStatus{}, err
	}
	if !validHexID(profile, 64) {
		return relayOperatorProfileStatus{}, memberError(http.StatusBadRequest, "INVALID_JSON")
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
	result := relayOperatorProfileStatus{Head: observation.head, ProfileID: profile}
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		if _, _, err := gate.RequireRelayOperator(ctx, tx, memberBearer(r), relayOperatorReadScopes); err != nil {
			return err
		}
		status, err := relaypolicy.ReadProfileBan(ctx, tx, profile)
		if err != nil || status.Revision < 0 || status.Revision > relayHostSafeInteger {
			return errRelayHostObservationDenied
		}
		result.BanRevision, result.Banned = status.Revision, status.Banned
		return nil
	})
	return result, err
}
