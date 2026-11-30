package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayEnrollmentPreparePath = "/api/v3/relay/enrollment/prepare"
	relayEnrollmentCommitPath  = "/api/v3/relay/enrollment/commit"
	relayEnrollmentPolicyPath  = "/api/v3/relay/enrollment/policy"
	relayEnrollmentIntentLimit = 2048
)

var errRelayEnrollmentCapacity = errors.New("Relay enrollment intent capacity reached")

type relayEnrollmentHTTPPolicy struct {
	intentTTL, grantTTL       time.Duration
	maxPending, maxPerSession int
	admission                 relaypolicy.AdmissionPolicy
}

func (policy relayEnrollmentHTTPPolicy) valid(maxRows int) bool {
	limits := policy.admission.Grants
	return policy.intentTTL.Milliseconds() > 0 && policy.grantTTL.Milliseconds() > policy.intentTTL.Milliseconds() &&
		policy.maxPerSession > 0 && policy.maxPerSession <= policy.maxPending && policy.maxPending <= maxRows &&
		limits.ActivePerProfile > 0 && limits.ActivePerIssuer > 0 && limits.StoredRecords >= 2 && limits.StoredRecords <= maxRows &&
		policy.grantTTL <= limits.MaxLifetime && policy.admission.Capacity.TotalProfiles > 0 &&
		policy.admission.Capacity.CheckAdmission(relaypolicy.Occupancy{}, relaypolicy.NoAccess, relaypolicy.NoAccess) == nil
}

type protectedRelayEnrollmentHTTP struct {
	community *protectedRuntime
	gate      *relayAuthorityGate
	policy    relayEnrollmentHTTPPolicy
	limited   http.HandlerFunc
	mu        sync.Mutex
	pending   map[string]relayEnrollmentIntent
}

func newProtectedRelayEnrollmentHTTP(runtime *protectedRuntime, gate *relayAuthorityGate, policy relayEnrollmentHTTPPolicy) (*protectedRelayEnrollmentHTTP, error) {
	if runtime == nil || runtime.store == nil || runtime.store.db == nil || !validHexID(runtime.store.protectedBinding, 64) ||
		!validHexID(runtime.serverID, 32) || !validHexID(runtime.cutoverDigest, 64) || gate == nil || gate.runtime == nil ||
		gate.runtime.store == nil || gate.runtime.store.db != runtime.store.db || gate.authority.db != runtime.store.db ||
		gate.runtime.store.relayEffectFence() != runtime.store.relayEffectFence() || gate.clock == nil || gate.observe == nil ||
		gate.transition == nil || !gate.authority.valid() || !policy.valid(gate.authority.maxRows) {
		return nil, errRelayEnrollmentDenied
	}
	handler := &protectedRelayEnrollmentHTTP{community: runtime, gate: gate, policy: policy, pending: make(map[string]relayEnrollmentIntent)}
	handler.limited = newProtectedRequestLimiter(runtime.store).limited(handler.serve)
	return handler, nil
}

func relayEnrollmentHTTPPath(value string) bool {
	return value == relayEnrollmentPreparePath || value == relayEnrollmentCommitPath || value == relayEnrollmentPolicyPath
}

func (handler *protectedRelayEnrollmentHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !relayEnrollmentHTTPPath(r.URL.Path) || r.RequestURI != r.URL.Path || r.URL.RawPath != "" || r.URL.IsAbs() ||
		r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	method := http.MethodPost
	if r.URL.Path == relayEnrollmentPolicyPath {
		method = http.MethodGet
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		memberFail(w, memberError(http.StatusMethodNotAllowed, "RELAY_ENROLLMENT_METHOD"))
		return
	}
	if !relayMailboxTLSRequest(r) || !r.TLS.HandshakeComplete || !directRelayEnrollmentHeaders(r.Header) {
		memberFail(w, memberError(http.StatusForbidden, "RELAY_ENROLLMENT_DENIED"))
		return
	}
	if len(r.Header.Values("Authorization")) != 1 || len(memberBearer(r)) != 43 {
		memberFail(w, memberError(http.StatusUnauthorized, "INVALID_PROTECTED_SESSION"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), relayMailboxRequestTimeout)
	defer cancel()
	if method == http.MethodGet {
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			w.Header().Set("Connection", "close")
			memberFail(w, memberError(http.StatusBadRequest, "INVALID_JSON"))
			return
		}
		handler.limited(w, r.WithContext(ctx))
		return
	}
	if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" {
		memberFail(w, memberError(http.StatusUnsupportedMediaType, "JSON_REQUIRED"))
		return
	}
	limit := int64(relayEnrollmentIntentLimit)
	if r.URL.Path == relayEnrollmentCommitPath {
		limit += relayRosterProofLimit
	}
	if r.ContentLength <= 0 || r.ContentLength > limit || len(r.TransferEncoding) != 0 {
		w.Header().Set("Connection", "close")
		memberFail(w, memberError(http.StatusBadRequest, "INVALID_JSON"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	handler.limited(w, r.WithContext(ctx))
}

func directRelayEnrollmentHeaders(headers http.Header) bool {
	for key := range headers {
		lower := strings.ToLower(key)
		if lower == "forwarded" || strings.HasPrefix(lower, "x-forwarded-") || lower == "x-real-ip" ||
			lower == "x-original-url" || lower == "x-rewrite-url" {
			return false
		}
	}
	return true
}

// The standalone wrapper handles matching aliases before ServeMux can turn
// them into redirects. Standalone never offers the endpoint without policy.
func relayEnrollmentHTTPNamespace(value string) bool {
	return relayEnrollmentHTTPPath(path.Clean(value))
}

func (handler *protectedRelayEnrollmentHTTP) serve(w http.ResponseWriter, r *http.Request) {
	var result any
	var err error
	switch r.URL.Path {
	case relayEnrollmentPolicyPath:
		result, err = handler.readPolicy(r.Context(), memberBearer(r))
	case relayEnrollmentPreparePath:
		result, err = handler.prepare(r.Context(), memberBearer(r), r.Body)
	case relayEnrollmentCommitPath:
		result, err = handler.commit(r.Context(), memberBearer(r), r.Body)
	}
	if err == nil {
		if err = r.Context().Err(); err == nil {
			_ = writeRelayMailboxHTTP(w, http.StatusOK, result)
			return
		}
	}
	var failure *membershipError
	switch {
	case errors.As(err, &failure):
		memberFail(w, failure)
	case errors.Is(err, errRelayEnrollmentCapacity):
		handler.gate.recordOperationError(err, true)
		memberFail(w, memberError(http.StatusTooManyRequests, "RELAY_ENROLLMENT_CAPACITY"))
	case errors.Is(err, errRelayResourcePressure), errors.Is(err, errRelayIngressPaused):
		memberFail(w, memberError(http.StatusServiceUnavailable, "RELAY_UNAVAILABLE"))
	default:
		memberFail(w, memberError(http.StatusForbidden, "RELAY_ENROLLMENT_DENIED"))
	}
}

type relayEnrollmentPolicyReply struct {
	RelayID      string `json:"relayId"`
	GenerationID string `json:"generationId"`
	MaxIntentMS  int64  `json:"maxIntentMs"`
	MaxGrantMS   int64  `json:"maxGrantMs"`
}

func (handler *protectedRelayEnrollmentHTTP) readPolicy(ctx context.Context, bearer string) (relayEnrollmentPolicyReply, error) {
	intent := relayEnrollmentIntent{CommunityAPI: 3, ServerID: handler.community.serverID, CutoverDigest: handler.community.cutoverDigest}
	if err := handler.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return handler.bindCommunitySession(ctx, tx, bearer, &intent)
	}); err != nil {
		return relayEnrollmentPolicyReply{}, errRelayEnrollmentDenied
	}
	scope := handler.gate.authority.scope
	return relayEnrollmentPolicyReply{RelayID: scope.RelayID, GenerationID: scope.GenerationID,
		MaxIntentMS: handler.policy.intentTTL.Milliseconds(), MaxGrantMS: handler.policy.grantTTL.Milliseconds()}, nil
}

func (handler *protectedRelayEnrollmentHTTP) bindCommunitySession(ctx context.Context, tx *sql.Tx, bearer string, intent *relayEnrollmentIntent) error {
	store := handler.community.store
	member, _, err := store.runtimeIdentityForToken(ctx, tx, bearer)
	if err != nil || member.ProfileID != member.EffectiveProfileID {
		return errRelayEnrollmentDenied
	}
	intent.CommunityProfileID, intent.CommunityDeviceID, intent.CommunitySessionID = member.ProfileID, member.DeviceID, member.SessionID
	if err := store.verifyRelayEnrollmentMember(ctx, tx, *intent, bearer); err != nil {
		return errRelayEnrollmentDenied
	}
	return nil
}

func (handler *protectedRelayEnrollmentHTTP) prepare(ctx context.Context, bearer string, body io.Reader) (any, error) {
	intent := relayEnrollmentIntent{CommunityAPI: 3, ServerID: handler.community.serverID, CutoverDigest: handler.community.cutoverDigest}
	if err := decodeRelayEnrollmentObject(body, relayEnrollmentTargetFields(&intent)); err != nil {
		return nil, err
	}
	gate, store := handler.gate, handler.community.store
	scope := gate.authority.scope
	if intent.RelayAudience != scope.RelayID || intent.RelayGeneration != scope.GenerationID ||
		!validHexID(intent.FriendsProfileID, 64) || !validHexID(intent.FriendsDeviceID, 64) || !validHexID(intent.FriendsRosterHead, 64) {
		return nil, errRelayEnrollmentDenied
	}
	var err error
	intent.Nonce, err = randomHex(32)
	if err != nil {
		return nil, err
	}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		if err := handler.bindCommunitySession(ctx, tx, bearer, &intent); err != nil {
			return err
		}
		if gate.pausedIngress != nil {
			return errRelayIngressPaused
		}
		var sessionExpires int64
		if err := tx.QueryRowContext(ctx, `SELECT expires_at FROM main.protected_runtime_sessions WHERE session_id=? AND binding=?`,
			intent.CommunitySessionID, store.protectedBinding).Scan(&sessionExpires); err != nil {
			return err
		}
		now := gate.clock()
		intent.ExpiresAt = min(sessionExpires, now.Add(handler.policy.intentTTL).UnixMilli())
		intent.GrantExpiresAt = now.Add(handler.policy.grantTTL).UnixMilli()
		if !intent.valid() || intent.ExpiresAt <= now.UnixMilli() || intent.GrantExpiresAt > relayHostSafeInteger {
			return errRelayEnrollmentDenied
		}
		return nil
	})
	if errors.Is(err, errRelayIngressPaused) {
		return nil, err
	}
	if err != nil || held.Err() != nil {
		return nil, errRelayEnrollmentDenied
	}
	if err := handler.remember(intent, gate.clock().UnixMilli()); err != nil {
		return nil, err
	}
	return struct {
		Intent relayEnrollmentIntent `json:"intent"`
	}{Intent: intent}, nil
}

func (handler *protectedRelayEnrollmentHTTP) remember(intent relayEnrollmentIntent, nowMS int64) error {
	handler.mu.Lock()
	defer handler.mu.Unlock()
	count := 0
	for nonce, saved := range handler.pending {
		if saved.ExpiresAt <= nowMS {
			delete(handler.pending, nonce)
		} else if saved.CommunitySessionID == intent.CommunitySessionID {
			count++
		}
	}
	if count >= handler.policy.maxPerSession || len(handler.pending) >= handler.policy.maxPending {
		return errRelayEnrollmentCapacity
	}
	if _, exists := handler.pending[intent.Nonce]; exists || intent.ExpiresAt <= nowMS {
		return errRelayEnrollmentDenied
	}
	handler.pending[intent.Nonce] = intent
	return nil
}

func (handler *protectedRelayEnrollmentHTTP) authorizeIssued(_ context.Context, _ membershipIdentityQuery,
	intent relayEnrollmentIntent, now time.Time) (relayEnrollmentAuthority, error) {
	handler.mu.Lock()
	saved, exists := handler.pending[intent.Nonce]
	handler.mu.Unlock()
	if !exists || saved != intent || saved.ExpiresAt <= now.UnixMilli() {
		return relayEnrollmentAuthority{}, errRelayEnrollmentDenied
	}
	return relayEnrollmentAuthority{Generation: saved.RelayGeneration, Policy: handler.policy.admission}, nil
}

func (handler *protectedRelayEnrollmentHTTP) commit(ctx context.Context, bearer string, body io.Reader) (any, error) {
	var intent relayEnrollmentIntent
	var intentJSON, rosterJSON json.RawMessage
	var communitySignature, friendsSignature string
	if err := decodeRelayEnrollmentObject(body, map[string]any{
		"intent": &intentJSON, "communitySignature": &communitySignature, "friendsSignature": &friendsSignature, "roster": &rosterJSON,
	}); err != nil {
		return nil, err
	}
	fields := relayEnrollmentTargetFields(&intent)
	fields["communityApi"], fields["serverId"], fields["cutoverDigest"] = &intent.CommunityAPI, &intent.ServerID, &intent.CutoverDigest
	fields["communityProfileId"], fields["communityDeviceId"], fields["communitySessionId"] = &intent.CommunityProfileID, &intent.CommunityDeviceID, &intent.CommunitySessionID
	fields["nonce"], fields["expiresAt"], fields["grantExpiresAt"] = &intent.Nonce, &intent.ExpiresAt, &intent.GrantExpiresAt
	if err := decodeRelayEnrollmentObject(bytes.NewReader(intentJSON), fields); err != nil {
		return nil, err
	}
	proof, err := readRelayRosterPublicationProof(rosterJSON)
	if err != nil {
		return nil, memberError(http.StatusBadRequest, "INVALID_JSON")
	}
	grant, err := handler.gate.enrollProtectedCommunityRelay(ctx, intent, bearer, communitySignature, friendsSignature, proof, handler.authorizeIssued)
	handler.gate.recordOperationError(err, true)
	if errors.Is(err, errRelayResourcePressure) || errors.Is(err, errRelayIngressPaused) {
		return nil, err
	}
	if err != nil {
		return nil, errRelayEnrollmentDenied
	}
	return struct {
		GrantID     string `json:"grantId"`
		ExpiresAtMS int64  `json:"expiresAtMs"`
		Reused      bool   `json:"reused"`
	}{GrantID: grant.GrantID, ExpiresAtMS: grant.ExpiresAtMS, Reused: grant.Reused}, nil
}

func relayEnrollmentTargetFields(intent *relayEnrollmentIntent) map[string]any {
	return map[string]any{"relayAudience": &intent.RelayAudience, "relayGeneration": &intent.RelayGeneration,
		"friendsProfileId": &intent.FriendsProfileID, "friendsDeviceId": &intent.FriendsDeviceID, "friendsRosterHead": &intent.FriendsRosterHead}
}

func decodeRelayEnrollmentObject(body io.Reader, fields map[string]any) error {
	invalid := memberError(http.StatusBadRequest, "INVALID_JSON")
	decoder := json.NewDecoder(body)
	if opening, err := decoder.Token(); err != nil || opening != json.Delim('{') {
		return invalid
	}
	for decoder.More() {
		key, err := decoder.Token()
		name, ok := key.(string)
		field := fields[name]
		if err != nil || !ok || field == nil || decoder.Decode(field) != nil {
			return invalid
		}
		delete(fields, name)
	}
	if closing, err := decoder.Token(); err != nil || closing != json.Delim('}') || len(fields) != 0 {
		return invalid
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return invalid
	}
	return nil
}
