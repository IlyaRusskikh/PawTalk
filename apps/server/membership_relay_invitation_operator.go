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

const (
	relayInvitationListPath = "/api/v3/relay/operator/invites/list"
	relayInvitationMakePath = "/api/v3/relay/operator/invites/create"
	relayInvitationDropPath = "/api/v3/relay/operator/invites/revoke"
	relayInvitationUsePath  = "/api/dm/v1/admission/invitation/redeem"
	relayInvitationPageSize = 32
	relayInvitationScopes   = relaypolicy.RelayOperatorView | relaypolicy.RelayOperatorInvitesManage
)

func relayOperatorInvitationPath(path string) bool {
	return path == relayInvitationListPath || path == relayInvitationMakePath || path == relayInvitationDropPath
}

type relayInvitationList struct {
	Head               relayHostAuthorityHead `json:"head"`
	AssignmentRevision int64                  `json:"assignmentRevision"`
	Rows               []relayInvitation      `json:"invitations"`
	After              string                 `json:"nextAfter"`
}

func (handler *protectedRelayOperatorHTTP) invitationList(r *http.Request) (relayInvitationList, error) {
	var after *string
	if err := decodeRelayEnrollmentObject(r.Body, map[string]any{"after": &after}); err != nil {
		return relayInvitationList{}, err
	}
	if after == nil || (*after != "" && !validHexID(*after, 64)) {
		return relayInvitationList{}, memberError(http.StatusBadRequest, "INVALID_JSON")
	}
	gate := handler.gate
	held, observation, release, err := gate.holdInvitationAuthority(r.Context())
	if err != nil {
		return relayInvitationList{}, err
	}
	defer release()
	result := relayInvitationList{Head: observation.head, Rows: make([]relayInvitation, 0, relayInvitationPageSize)}
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		_, assignment, err := gate.RequireRelayOperator(ctx, tx, memberBearer(r), relayInvitationScopes)
		if err != nil {
			return err
		}
		result.AssignmentRevision = assignment.Revision
		present, err := relayResetTableExists(ctx, tx, relayInvitationTable)
		if err != nil || !present {
			return err
		}
		scope := gate.authority.scope
		rows, err := tx.QueryContext(ctx, `SELECT invite_id,profile_id,expires_ms,grant_expires_ms,state
			FROM main.relay_admission_invitations WHERE relay_id=? AND generation_id=? AND invite_id>?
			ORDER BY invite_id LIMIT ?`, scope.RelayID, scope.GenerationID, *after, relayInvitationPageSize+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if len(result.Rows) == relayInvitationPageSize {
				result.After = result.Rows[len(result.Rows)-1].ID
				break
			}
			var invitation relayInvitation
			if err := rows.Scan(&invitation.ID, &invitation.ProfileID, &invitation.ExpiresMS, &invitation.GrantExpiresMS,
				&invitation.State); err != nil {
				return err
			}
			result.Rows = append(result.Rows, invitation)
		}
		return rows.Err()
	})
	return result, err
}

type relayOperatorInvitationRequest struct {
	record            relayInvitationRecord
	head              relayHostAuthorityHead
	server, operation string
	until             int64
	signature         string
}

func (handler *protectedRelayOperatorHTTP) mutateInvitation(r *http.Request, create bool) (relayHostAuthorityHead, error) {
	var request relayOperatorInvitationRequest
	record, head := &request.record, &request.head
	actor := &record.issuer
	fields := map[string]any{"serverId": &request.server, "relayId": &actor.Room.RelayID, "generationId": &actor.Room.GenerationID,
		"cutoverDigest": &actor.CutoverDigest, "originalProfileId": &actor.OriginalProfileID, "effectiveProfileId": &actor.EffectiveProfileID,
		"deviceId": &actor.DeviceID, "assignmentRevision": &record.issuerRevision, "headRevision": &head.Revision,
		"headOperation": &head.Operation, "headDigest": &head.Digest, "operationId": &request.operation,
		"inviteId": &record.ID, "profileId": &record.ProfileID, "validUntilMs": &request.until, "signature": &request.signature}
	if create {
		fields["tokenDigest"], fields["expiresAtMs"], fields["grantExpiresAtMs"] = &record.digest, &record.ExpiresMS, &record.GrantExpiresMS
	}
	if err := decodeRelayEnrollmentObject(r.Body, fields); err != nil {
		return relayHostAuthorityHead{}, err
	}
	frame, err := request.frame(create)
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	signature, err := decodeFixed(request.signature, ed25519.SignatureSize)
	if err != nil {
		return relayHostAuthorityHead{}, errRelayInvitationDenied
	}
	gate := handler.gate
	authorize := func(ctx context.Context, tx *sql.Tx) error {
		current, assignment, err := gate.RequireRelayOperator(ctx, tx, memberBearer(r), relayInvitationScopes)
		now := gate.clock().UnixMilli()
		if err != nil || current != *actor || assignment.Revision != record.issuerRevision ||
			request.server != handler.community.serverID || now >= request.until || request.until-now > relayOperatorIntentTTL.Milliseconds() {
			return errRelayInvitationDenied
		}
		server, key, err := protectedSigner(ctx, tx, actor.DeviceID)
		if err != nil || server != request.server || !ed25519.Verify(key, frame, signature) {
			return errRelayInvitationDenied
		}
		return nil
	}
	if err := gate.authorityTransaction(r.Context(), authorize); err != nil {
		return relayHostAuthorityHead{}, err
	}
	held, observation, release, err := gate.holdInvitationAuthority(r.Context())
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	defer release()
	if observation.head != *head {
		return relayHostAuthorityHead{}, errRelayOperatorHeadChanged
	}
	if create {
		if err := gate.invitationIntake(); err != nil {
			return relayHostAuthorityHead{}, err
		}
	}
	return gate.changeObserved(held, observation, request.operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := authorize(ctx, tx); err != nil {
			return err
		}
		if err := verifyRelayWriteBoundary(ctx, tx, []string{relayInvitationTable, "relay_server_authority"}, true); err != nil {
			return err
		}
		if create {
			return gate.makeInvitation(ctx, tx, *record)
		}
		present, err := relayResetTableExists(ctx, tx, relayInvitationTable)
		if err != nil || !present {
			return errRelayInvitationChanged
		}
		existing, err := readRelayInvitation(ctx, tx, actor.Room, record.ID)
		if err != nil || existing.ProfileID != record.ProfileID || existing.State != relayInvitationPending {
			return errRelayInvitationChanged
		}
		return finishRelayInvitation(ctx, tx, actor.Room, record.ID, relayInvitationRevoked, "")
	})
}

func (request relayOperatorInvitationRequest) frame(create bool) ([]byte, error) {
	record := request.record
	actor := record.issuer
	for _, field := range []string{actor.Room.RelayID, actor.Room.GenerationID, actor.CutoverDigest, actor.OriginalProfileID,
		actor.EffectiveProfileID, actor.DeviceID, request.operation, record.ID, record.ProfileID} {
		if !validHexID(field, 64) {
			return nil, errRelayInvitationDenied
		}
	}
	if !validHexID(request.server, 32) || !request.head.valid() || request.operation == request.head.Operation ||
		record.issuerRevision <= 0 || record.issuerRevision > relayHostSafeInteger || request.until <= 0 || request.until > relayHostSafeInteger {
		return nil, errRelayInvitationDenied
	}
	fields := []string{"pawtalk-protected-relay-invitation-revoke-v1", request.server, actor.CutoverDigest, actor.Room.RelayID,
		actor.Room.GenerationID, actor.OriginalProfileID, actor.EffectiveProfileID, actor.DeviceID, strconv.FormatInt(record.issuerRevision, 10),
		request.head.Operation, request.head.Digest, strconv.FormatInt(request.head.Revision, 10), request.operation, record.ID, record.ProfileID}
	if create {
		if !validHexID(record.digest, 64) || record.ExpiresMS <= 0 || record.GrantExpiresMS <= record.ExpiresMS ||
			record.GrantExpiresMS > relayHostSafeInteger {
			return nil, errRelayInvitationDenied
		}
		fields[0] = "pawtalk-protected-relay-invitation-create-v1"
		fields = append(fields, record.digest, strconv.FormatInt(record.ExpiresMS, 10), strconv.FormatInt(record.GrantExpiresMS, 10))
	}
	return signatureFrame(append(fields, strconv.FormatInt(request.until, 10))...)
}

func (gate *relayAuthorityGate) makeInvitation(ctx context.Context, tx *sql.Tx, record relayInvitationRecord) error {
	now := gate.clock().UnixMilli()
	lifetime, err := gate.grantLifetimePolicy(ctx, tx)
	if err != nil {
		return err
	}
	if now >= record.ExpiresMS || record.ExpiresMS-now > gate.invitePolicy.maxLifetime.Milliseconds() ||
		record.GrantExpiresMS-now > lifetime.EffectiveMaxMS {
		return errRelayInvitationDenied
	}
	ban, err := relaypolicy.ReadProfileBan(ctx, tx, record.ProfileID)
	if err != nil || ban.Banned {
		return errRelayInvitationDenied
	}
	var duplicate bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.relay_admission_grants WHERE grant_id=?)`,
		record.ID).Scan(&duplicate); err != nil {
		return err
	}
	if duplicate {
		return errRelayInvitationChanged
	}
	if err := ensureRelayInvitations(ctx, tx); err != nil {
		return err
	}
	return createRelayInvitation(ctx, tx, *gate.invitePolicy, record, now)
}

func (gate *relayAuthorityGate) holdInvitationAuthority(ctx context.Context) (context.Context, verifiedRelayHostObservation, func(), error) {
	fence := gate.runtime.store.relayEffectFence()
	if !fence.TryLock() {
		return nil, verifiedRelayHostObservation{}, nil, errRelayInvitationDenied
	}
	return gate.holdCurrentFenced(ctx, fence.Unlock)
}

func (gate *relayAuthorityGate) invitationIntake() error {
	if gate.pausedIngress != nil {
		return errRelayIngressPaused
	}
	if gate.resourcePressure.constrained(gate.clock()) {
		return errRelayResourcePressure
	}
	return nil
}

func classifyRelayInvitationHTTPError(err error) error {
	switch {
	case errors.Is(err, errRelayRequestRate):
		return memberError(http.StatusTooManyRequests, "RATE_LIMIT")
	case errors.Is(err, errRelayInvitationCapacity):
		return memberError(http.StatusTooManyRequests, "RELAY_INVITATION_CAPACITY")
	case errors.Is(err, relaypolicy.ErrProfileLimit), errors.Is(err, relaypolicy.ErrExternalLimit),
		errors.Is(err, relaypolicy.ErrProfileGrantLimit), errors.Is(err, relaypolicy.ErrStoredGrantLimit):
		return memberError(http.StatusTooManyRequests, "RELAY_GRANT_CAPACITY")
	case errors.Is(err, errRelayOperatorHeadChanged):
		return memberError(http.StatusConflict, "RELAY_OPERATOR_HEAD_CHANGED")
	case errors.Is(err, errRelayInvitationChanged), errors.Is(err, relaypolicy.ErrGrantExists):
		return memberError(http.StatusConflict, "RELAY_INVITATION_CHANGED")
	case errors.Is(err, errRelayIngressPaused), errors.Is(err, errRelayResourcePressure):
		return memberError(http.StatusServiceUnavailable, "RELAY_UNAVAILABLE")
	default:
		return err
	}
}
