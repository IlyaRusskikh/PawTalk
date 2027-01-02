package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayOperatorAccessPath  = "/api/v3/relay/operator/access"
	relayOperatorListPath    = "/api/v3/relay/operator/grants/list"
	relayOperatorExpiryPath  = "/api/v3/relay/operator/grants/expiry"
	relayOperatorIssuePath   = "/api/v3/relay/operator/grants/issue"
	relayOperatorRevokePath  = "/api/v3/relay/operator/grants/revoke"
	relayOperatorBanPath     = "/api/v3/relay/operator/profiles/ban"
	relayOperatorStatusPath  = "/api/v3/relay/operator/profiles/status"
	relayOperatorDetailsPath = "/api/v3/relay/operator/profiles/details"
	relayOperatorIntentTTL   = time.Minute
)

type protectedRelayOperatorHTTP struct {
	community        *protectedRuntime
	gate             *relayAuthorityGate
	mailbox          *relayDeviceMailbox
	rate             *relayRequestRate
	slots            chan struct{}
	moderationOffers relayModerationOffers
}

func newProtectedRelayOperatorHTTP(runtime *protectedRuntime, gate *relayAuthorityGate) *protectedRelayOperatorHTTP {
	if runtime == nil || runtime.store == nil || gate == nil || gate.runtime == nil || gate.operatorAccess == nil ||
		runtime.store != gate.runtime.store || gate.authority.db != runtime.store.db || gate.clock == nil ||
		gate.observe == nil || gate.transition == nil {
		return nil
	}
	return &protectedRelayOperatorHTTP{community: runtime, gate: gate, slots: make(chan struct{}, 8),
		rate: newRelayRequestRate(relayRequestRateLimits{authTotal: 480, authIP: 60}, gate.clock)}
}

func relayOperatorHTTPPath(value string) bool {
	switch value {
	case relayOperatorAccessPath, relayOperatorListPath, relayOperatorExpiryPath, relayOperatorIssuePath,
		relayOperatorRevokePath, relayOperatorBanPath, relayOperatorStatusPath, relayOperatorHealthPath, relayOperatorAuditPath,
		relayOperatorOwnDevicePairIssuePath, relayOperatorOwnDevicePairRevokePath,
		relayOperatorOwnDeviceContentIssuePath, relayOperatorOwnDeviceContentRevokePath,
		relayInvitationListPath, relayInvitationMakePath, relayInvitationDropPath, relayModerationOfferPath, relayOperatorDetailsPath,
		relayOperatorLifetimePath, relayOperatorLifetimeSetPath:
		return true
	default:
		return false
	}
}

func relayOperatorHTTPNamespace(value string) bool {
	return relayOperatorHTTPPath(path.Clean(value))
}

func (handler *protectedRelayOperatorHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !relayOperatorHTTPPath(r.URL.Path) || r.RequestURI != r.URL.Path || r.URL.RawPath != "" || r.URL.IsAbs() ||
		r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if (r.URL.Path == relayOperatorHealthPath && handler.mailbox == nil) ||
		(r.URL.Path == relayOperatorAuditPath && handler.gate.operations == nil) ||
		((r.URL.Path == relayOperatorOwnDevicePairIssuePath || r.URL.Path == relayOperatorOwnDevicePairRevokePath ||
			r.URL.Path == relayOperatorOwnDeviceContentIssuePath || r.URL.Path == relayOperatorOwnDeviceContentRevokePath) &&
			!handler.gate.permanentOwnDevicePairAvailable()) ||
		((r.URL.Path == relayOperatorOwnDeviceContentIssuePath || r.URL.Path == relayOperatorOwnDeviceContentRevokePath) &&
			!handler.gate.runtime.ownDeviceContent) ||
		(relayOperatorInvitationPath(r.URL.Path) && handler.gate.invitePolicy == nil) {
		http.NotFound(w, r)
		return
	}
	method := http.MethodGet
	switch r.URL.Path {
	case relayOperatorAccessPath, relayOperatorHealthPath, relayOperatorAuditPath, relayOperatorLifetimePath:
	default:
		method = http.MethodPost
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		memberFail(w, memberError(http.StatusMethodNotAllowed, "RELAY_OPERATOR_METHOD"))
		return
	}
	if !relayMailboxTLSRequest(r) || !r.TLS.HandshakeComplete || !directRelayEnrollmentHeaders(r.Header) {
		handler.gate.noteOperatorDenial(8)
		memberFail(w, memberError(http.StatusForbidden, "RELAY_OPERATOR_DENIED"))
		return
	}
	if len(r.Header.Values("Authorization")) != 1 || len(memberBearer(r)) != 43 {
		memberFail(w, memberError(http.StatusUnauthorized, "INVALID_PROTECTED_SESSION"))
		return
	}
	if len(r.TransferEncoding) != 0 || (method == http.MethodGet && r.ContentLength != 0) ||
		(method == http.MethodPost && (r.ContentLength <= 0 || r.ContentLength > 2048)) {
		w.Header().Set("Connection", "close")
		memberFail(w, memberError(http.StatusBadRequest, "INVALID_JSON"))
		return
	}
	if method == http.MethodPost {
		if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" {
			memberFail(w, memberError(http.StatusUnsupportedMediaType, "JSON_REQUIRED"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 2048)
	}
	ctx, cancel := context.WithTimeout(r.Context(), relayMailboxRequestTimeout)
	defer cancel()
	if err := handler.rate.admitAuthentication(r.RemoteAddr); err != nil {
		w.Header().Set("Retry-After", "60")
		memberFail(w, memberError(http.StatusTooManyRequests, "RATE_LIMIT"))
		return
	}
	select {
	case handler.slots <- struct{}{}:
		defer func() { <-handler.slots }()
	default:
		memberFail(w, memberError(http.StatusServiceUnavailable, "RELAY_UNAVAILABLE"))
		return
	}
	// Denied Community callers must not acquire the room effect fence or
	// query the Host. All reads and writes recheck the grant under that fence.
	required := relaypolicy.RelayOperatorView
	switch r.URL.Path {
	case relayOperatorAuditPath:
		required |= relaypolicy.RelayOperatorAuditView
	case relayOperatorListPath, relayOperatorStatusPath, relayOperatorDetailsPath:
		required |= relaypolicy.RelayOperatorUsersView
	case relayOperatorExpiryPath:
		required |= relaypolicy.RelayOperatorUsersManage
	case relayOperatorIssuePath, relayOperatorRevokePath, relayOperatorBanPath, relayModerationOfferPath,
		relayOperatorOwnDevicePairIssuePath, relayOperatorOwnDevicePairRevokePath,
		relayOperatorOwnDeviceContentIssuePath, relayOperatorOwnDeviceContentRevokePath:
		required = relayOperatorMutationScopes
	case relayInvitationListPath, relayInvitationMakePath, relayInvitationDropPath:
		required = relayInvitationScopes
	case relayOperatorLifetimePath, relayOperatorLifetimeSetPath:
		required = relayOperatorLifetimeScopes
	}
	entered, granted := false, false
	if err := handler.gate.authorityTransaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		entered = true
		_, _, err := handler.gate.RequireRelayOperator(ctx, tx, memberBearer(r), required)
		granted = err == nil
		return err
	}); err != nil {
		if !entered {
			handler.gate.noteOperatorDenial(9)
		} else if granted {
			handler.gate.noteOperatorDenial(10)
		}
		memberFail(w, memberError(http.StatusForbidden, "RELAY_OPERATOR_DENIED"))
		return
	}
	handler.serve(w, r.WithContext(ctx))
}

type relayOperatorAccessReply struct {
	ServerID           string                          `json:"serverId"`
	CutoverDigest      string                          `json:"cutoverDigest"`
	RelayID            string                          `json:"relayId"`
	GenerationID       string                          `json:"generationId"`
	OriginalProfileID  string                          `json:"originalProfileId"`
	EffectiveProfileID string                          `json:"effectiveProfileId"`
	DeviceID           string                          `json:"deviceId"`
	Scopes             relaypolicy.RelayOperatorScopes `json:"scopes"`
	Head               relayHostAuthorityHead          `json:"head"`
	ObservedAtMS       int64                           `json:"observedAtMs"`
}

type relayOperatorInventoryReply struct {
	Head   relayHostAuthorityHead  `json:"head"`
	Grants relayGrantInventoryPage `json:"grants"`
}

func (handler *protectedRelayOperatorHTTP) inventory(r *http.Request) (relayOperatorInventoryReply, error) {
	var cursor *string
	if err := decodeRelayEnrollmentObject(r.Body, map[string]any{"cursor": &cursor}); err != nil {
		return relayOperatorInventoryReply{}, err
	}
	if cursor == nil || len(*cursor) > relayGrantInventoryCursorLimit {
		return relayOperatorInventoryReply{}, memberError(http.StatusBadRequest, "INVALID_JSON")
	}
	bearer := memberBearer(r)
	authorize := func(ctx context.Context, tx *sql.Tx) (string, error) {
		binding, assignment, err := handler.gate.RequireRelayOperator(ctx, tx, bearer, relaypolicy.RelayOperatorView|relaypolicy.RelayOperatorUsersView)
		if err != nil {
			return "", err
		}
		return binding.CutoverDigest + "." + binding.OriginalProfileID + "." + binding.EffectiveProfileID + "." +
			binding.DeviceID + "." + strconv.FormatInt(assignment.Revision, 10), nil
	}
	var reply relayOperatorInventoryReply
	err := collectRelayGrantInventoryForAudience(r.Context(), handler.gate, *cursor, authorize,
		func(_ context.Context, observation verifiedRelayHostObservation, page relayGrantInventoryPage) error {
			reply = relayOperatorInventoryReply{Head: observation.head, Grants: page}
			return nil
		})
	return reply, err
}

func (handler *protectedRelayOperatorHTTP) access(ctx context.Context, bearer string) (relayOperatorAccessReply, error) {
	fence := handler.gate.runtime.store.relayEffectFence()
	if !fence.TryLock() {
		return relayOperatorAccessReply{}, errRelayHostObservationDenied
	}
	held, observation, release, err := handler.gate.holdCurrentFenced(ctx, fence.Unlock)
	if err != nil {
		return relayOperatorAccessReply{}, err
	}
	defer release()
	var result relayOperatorAccessReply
	err = handler.gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := handler.gate.authority.verifyHost(ctx, tx, handler.gate.runtime, handler.gate.project, observation); err != nil {
			return err
		}
		binding, assignment, err := handler.gate.RequireRelayOperator(ctx, tx, bearer, relaypolicy.RelayOperatorView)
		if err != nil {
			return err
		}
		result = relayOperatorAccessReply{
			ServerID: handler.community.serverID, CutoverDigest: binding.CutoverDigest,
			RelayID: binding.Room.RelayID, GenerationID: binding.Room.GenerationID, OriginalProfileID: binding.OriginalProfileID,
			EffectiveProfileID: binding.EffectiveProfileID, DeviceID: binding.DeviceID, Scopes: assignment.Scopes,
			Head: observation.head, ObservedAtMS: handler.gate.clock().UnixMilli(),
		}
		return nil
	})
	return result, err
}

type relayOperatorExpiryRequest struct {
	serverID   string
	actor      relaypolicy.RelayOperatorBinding
	head       relayHostAuthorityHead
	operation  string
	profile    string
	grant      string
	expectedMS int64
	newMS      int64
	untilMS    int64
	signature  string
}

func (request relayOperatorExpiryRequest) frame() ([]byte, error) {
	if !validHexID(request.serverID, 32) || !validHexID(request.actor.CutoverDigest, 64) ||
		!validHexID(request.actor.OriginalProfileID, 64) || !validHexID(request.actor.EffectiveProfileID, 64) ||
		!validHexID(request.actor.DeviceID, 64) || !validHexID(request.actor.Room.RelayID, 64) ||
		!validHexID(request.actor.Room.GenerationID, 64) || !validHexID(request.operation, 64) ||
		!validHexID(request.profile, 64) || !request.head.valid() || len(request.grant) == 0 || len(request.grant) > 128 ||
		request.expectedMS <= 0 || request.expectedMS > relayHostSafeInteger || request.newMS <= 0 ||
		request.newMS > relayHostSafeInteger || request.untilMS <= 0 || request.untilMS > relayHostSafeInteger {
		return nil, errRelayHostObservationDenied
	}
	return signatureFrame("pawtalk-protected-relay-grant-expiry-v1", request.serverID, request.actor.CutoverDigest,
		request.actor.Room.RelayID, request.actor.Room.GenerationID, request.actor.OriginalProfileID,
		request.actor.EffectiveProfileID, request.actor.DeviceID, request.head.Operation, request.head.Digest,
		strconv.FormatInt(request.head.Revision, 10), request.operation, request.profile, request.grant,
		strconv.FormatInt(request.expectedMS, 10), strconv.FormatInt(request.newMS, 10), strconv.FormatInt(request.untilMS, 10))
}

func (handler *protectedRelayOperatorHTTP) expire(r *http.Request) (relayHostAuthorityHead, error) {
	var request relayOperatorExpiryRequest
	if err := decodeRelayEnrollmentObject(r.Body, map[string]any{
		"serverId": &request.serverID, "cutoverDigest": &request.actor.CutoverDigest,
		"relayId": &request.actor.Room.RelayID, "generationId": &request.actor.Room.GenerationID,
		"originalProfileId": &request.actor.OriginalProfileID, "effectiveProfileId": &request.actor.EffectiveProfileID,
		"deviceId": &request.actor.DeviceID, "headRevision": &request.head.Revision, "headOperation": &request.head.Operation,
		"headDigest": &request.head.Digest, "operationId": &request.operation, "grantId": &request.grant,
		"profileId": &request.profile, "expectedExpiresAtMs": &request.expectedMS, "expiresAtMs": &request.newMS,
		"validUntilMs": &request.untilMS, "signature": &request.signature,
	}); err != nil {
		return relayHostAuthorityHead{}, err
	}
	frame, err := request.frame()
	if err != nil || len(request.signature) != 86 {
		return relayHostAuthorityHead{}, errRelayHostObservationDenied
	}
	signature, err := decodeFixed(request.signature, ed25519.SignatureSize)
	if err != nil {
		return relayHostAuthorityHead{}, errRelayHostObservationDenied
	}
	bearer := memberBearer(r)
	intent := relayGrantExpiryIntent{Scope: request.actor.Room, ExpectedHead: request.head, Operation: request.operation,
		ProfileID: request.profile, Change: relaypolicy.GrantExpiryChange{GrantID: request.grant,
			ExpectedExpiresAt: time.UnixMilli(request.expectedMS), ExpiresAt: time.UnixMilli(request.newMS)}}
	return handler.gate.changeRelayGrantExpiry(r.Context(), intent, handler.gate.operatorAccess.Grants,
		func(ctx context.Context, tx *sql.Tx, _ relayGrantExpiryIntent) error {
			binding, _, err := handler.gate.RequireRelayOperator(ctx, tx, bearer, relaypolicy.RelayOperatorView|relaypolicy.RelayOperatorUsersManage)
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
		})
}

func (handler *protectedRelayOperatorHTTP) serve(w http.ResponseWriter, r *http.Request) {
	var result any
	var err error
	switch r.URL.Path {
	case relayOperatorAccessPath:
		result, err = handler.access(r.Context(), memberBearer(r))
	case relayOperatorHealthPath:
		result, err = collectRelayOperatorHealth(r.Context(), *handler.mailbox, memberBearer(r))
	case relayOperatorAuditPath:
		result, err = collectRelayOperatorAudit(r.Context(), handler.gate, memberBearer(r))
	case relayOperatorListPath:
		result, err = handler.inventory(r)
	case relayOperatorExpiryPath:
		result, err = handler.expire(r)
	case relayOperatorIssuePath:
		result, err = handler.mutate(r, relayOperatorIssueGrant)
	case relayOperatorRevokePath:
		result, err = handler.mutate(r, relayOperatorRevokeGrant)
	case relayOperatorBanPath:
		result, err = handler.mutate(r, relayOperatorSetBan)
	case relayOperatorOwnDevicePairIssuePath, relayOperatorOwnDevicePairRevokePath,
		relayOperatorOwnDeviceContentIssuePath, relayOperatorOwnDeviceContentRevokePath:
		result, err = handler.mutatePermanentOwnDevicePair(r,
			r.URL.Path == relayOperatorOwnDevicePairRevokePath || r.URL.Path == relayOperatorOwnDeviceContentRevokePath,
			r.URL.Path == relayOperatorOwnDeviceContentIssuePath || r.URL.Path == relayOperatorOwnDeviceContentRevokePath)
	case relayOperatorStatusPath:
		result, err = handler.profileStatus(r)
	case relayOperatorDetailsPath:
		result, err = handler.profileDetails(r)
	case relayOperatorLifetimePath:
		result, err = handler.lifetimePolicy(r)
	case relayOperatorLifetimeSetPath:
		result, err = handler.setLifetimePolicy(r)
	case relayModerationOfferPath:
		result, err = handler.resolveModerationOffer(r)
	case relayInvitationListPath:
		result, err = handler.invitationList(r)
	case relayInvitationMakePath, relayInvitationDropPath:
		result, err = handler.mutateInvitation(r, r.URL.Path == relayInvitationMakePath)
	}
	if relayOperatorInvitationPath(r.URL.Path) {
		err = classifyRelayInvitationHTTPError(err)
	}
	if err == nil {
		if r.URL.Path == relayOperatorAccessPath {
			w.Header().Set("PawTalk-Relay-Operator-Actions", "issue,revoke,ban")
			w.Header().Set("PawTalk-Relay-Operator-Profile-Details", "v1")
			w.Header().Set("PawTalk-Relay-Operator-Policy", "grant-lifetime-v1")
			if handler.gate.invitePolicy != nil {
				w.Header().Set("PawTalk-Relay-Operator-Invitations", "v1")
			}
			var observations []string
			if handler.mailbox != nil {
				observations = append(observations, "health")
			}
			if handler.gate.operations != nil {
				observations = append(observations, "audit")
			}
			if len(observations) != 0 {
				w.Header().Set("PawTalk-Relay-Operator-Observations", strings.Join(observations, ","))
			}
		}
		_ = writeRelayMailboxHTTP(w, http.StatusOK, result)
		return
	}
	var response *membershipError
	switch {
	case errors.As(err, &response):
		memberFail(w, response)
	case errors.Is(err, relaypolicy.ErrGrantExpiryChanged), errors.Is(err, relaypolicy.ErrGrantNotFound):
		memberFail(w, memberError(http.StatusConflict, "RELAY_GRANT_CHANGED"))
	case errors.Is(err, relaypolicy.ErrGrantLifetime), errors.Is(err, relaypolicy.ErrDelegationDenied),
		errors.Is(err, relaypolicy.ErrInvalidGrant):
		memberFail(w, memberError(http.StatusBadRequest, "RELAY_GRANT_EXPIRY_INVALID"))
	default:
		memberFail(w, memberError(http.StatusForbidden, "RELAY_OPERATOR_DENIED"))
	}
}
