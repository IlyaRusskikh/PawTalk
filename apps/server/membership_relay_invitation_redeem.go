package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayInvitationRedeemer struct {
	gate  *relayAuthorityGate
	rate  *relayRequestRate
	slots chan struct{}
}

func newRelayInvitationRedeemer(gate *relayAuthorityGate) *relayInvitationRedeemer {
	if gate == nil || gate.invitePolicy == nil || gate.operatorAccess == nil || !gate.invitePolicy.valid(gate.authority.maxRows) {
		return nil
	}
	return &relayInvitationRedeemer{gate: gate, rate: newRelayRequestRate(gate.invitePolicy.rates, gate.clock), slots: make(chan struct{}, 8)}
}

type relayInvitationUseRequest struct {
	scope      relaypolicy.FriendCodeScope
	id, device string
	digest     string
	until      int64
	roster     verifiedRelayRoster
}

type relayInvitationUseResult struct {
	RelayID        string `json:"relayId"`
	GenerationID   string `json:"generationId"`
	GrantID        string `json:"grantId"`
	GrantExpiresMS int64  `json:"grantExpiresAtMs"`
}

func (handler *relayInvitationRedeemer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != relayInvitationUsePath || r.RequestURI != relayInvitationUsePath || r.URL.RawPath != "" || r.URL.IsAbs() ||
		r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		memberFail(w, memberError(http.StatusMethodNotAllowed, "RELAY_INVITATION_METHOD"))
		return
	}
	if !relayMailboxTLSRequest(r) || !r.TLS.HandshakeComplete || !directRelayEnrollmentHeaders(r.Header) ||
		len(r.Header.Values("Authorization")) != 0 {
		memberFail(w, memberError(http.StatusForbidden, "RELAY_INVITATION_DENIED"))
		return
	}
	limit := int64(relayRosterPublicationBodyLimit(0))
	if len(r.TransferEncoding) != 0 || r.ContentLength <= 0 || r.ContentLength > limit {
		w.Header().Set("Connection", "close")
		memberFail(w, memberError(http.StatusBadRequest, "INVALID_JSON"))
		return
	}
	if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" {
		memberFail(w, memberError(http.StatusUnsupportedMediaType, "JSON_REQUIRED"))
		return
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
	r = r.WithContext(ctx)
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	request, err := handler.read(r)
	if err == nil {
		var result relayInvitationUseResult
		result, err = handler.redeem(ctx, request)
		if err == nil {
			_ = writeRelayMailboxHTTP(w, http.StatusOK, result)
			return
		}
	}
	var response *membershipError
	if !errors.As(classifyRelayInvitationHTTPError(err), &response) {
		memberFail(w, memberError(http.StatusForbidden, "RELAY_INVITATION_DENIED"))
		return
	}
	if response.Status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "60")
	}
	memberFail(w, response)
}

func (handler *relayInvitationRedeemer) read(r *http.Request) (relayInvitationUseRequest, error) {
	var request relayInvitationUseRequest
	var proof json.RawMessage
	var token, signature string
	err := decodeRelayEnrollmentObject(r.Body, map[string]any{"relayId": &request.scope.RelayID,
		"generationId": &request.scope.GenerationID, "inviteId": &request.id, "token": &token, "deviceId": &request.device,
		"roster": &proof, "validUntilMs": &request.until, "signature": &signature})
	if err != nil {
		return request, err
	}
	if request.scope != handler.gate.authority.scope || !validHexID(request.id, 64) || !validHexID(request.device, 64) ||
		request.until <= 0 || request.until > relayHostSafeInteger {
		return request, errRelayInvitationDenied
	}
	secret, err := decodeFixed(token, 32)
	if err != nil {
		return request, errRelayInvitationDenied
	}
	hash := sha256.Sum256(secret)
	clear(secret)
	request.digest = hex.EncodeToString(hash[:])
	roster, err := readRelayRosterPublicationProof(proof)
	if err != nil {
		return request, errRelayInvitationDenied
	}
	request.roster, err = verifyRelayRoster(roster)
	if err != nil || !handler.proofLive(request) {
		return request, errRelayInvitationDenied
	}
	key, err := decodeFixed(relayRosterDeviceKey(roster.Record, request.device), ed25519.PublicKeySize)
	if err != nil {
		return request, errRelayInvitationDenied
	}
	binding, err := relayTLSStateBinding(*r.TLS)
	if err != nil {
		return request, errRelayInvitationDenied
	}
	frame, err := request.frame(binding)
	if err != nil {
		return request, errRelayInvitationDenied
	}
	sig, err := decodeFixed(signature, ed25519.SignatureSize)
	if err != nil || !ed25519.Verify(key, frame, sig) {
		return request, errRelayInvitationDenied
	}
	return request, nil
}

func (request relayInvitationUseRequest) frame(binding [32]byte) ([]byte, error) {
	return signatureFrame("pawtalk-relay-admission-invitation-redeem-v1", request.scope.RelayID, request.scope.GenerationID,
		request.id, request.digest, request.roster.profileID, request.device, request.roster.head,
		strconv.FormatInt(request.until, 10), hex.EncodeToString(binding[:]))
}

func (handler *relayInvitationRedeemer) proofLive(request relayInvitationUseRequest) bool {
	now := handler.gate.clock().UnixMilli()
	expires := request.roster.proof.Record.ExpiresMS
	return now < request.until && request.until-now <= relayOperatorIntentTTL.Milliseconds() &&
		expires > now && expires-now <= handler.gate.invitePolicy.maxRosterWindow.Milliseconds()
}

func (handler *relayInvitationRedeemer) verifyUse(ctx context.Context, tx *sql.Tx,
	request relayInvitationUseRequest) (relayInvitationRecord, error) {
	gate := handler.gate
	now := gate.clock().UnixMilli()
	if !handler.proofLive(request) {
		return relayInvitationRecord{}, errRelayInvitationDenied
	}
	record, err := readRelayInvitation(ctx, tx, request.scope, request.id)
	if err != nil || record.ProfileID != request.roster.profileID ||
		subtle.ConstantTimeCompare([]byte(record.digest), []byte(request.digest)) != 1 ||
		record.ExpiresMS <= now || record.State == relayInvitationRevoked {
		return relayInvitationRecord{}, errRelayInvitationDenied
	}
	known, err := loadRelayRoster(ctx, tx, request.scope, record.ProfileID)
	if !errors.Is(err, sql.ErrNoRows) && (err != nil || known.quarantined || known.proof.Record.Revision != request.roster.proof.Record.Revision ||
		known.head != request.roster.head) {
		return relayInvitationRecord{}, errRelayInvitationDenied
	}
	if record.State == relayInvitationRedeemed {
		expires, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now, record.ProfileID, record.ID)
		if err != nil || record.redeemedDevice != request.device {
			return relayInvitationRecord{}, errRelayInvitationDenied
		}
		record.GrantExpiresMS = expires
		return record, nil
	}
	issuer, err := gate.runtime.store.relayOperatorBinding(ctx, tx, request.scope, record.issuer.DeviceID)
	if err != nil || issuer != record.issuer {
		return relayInvitationRecord{}, errRelayInvitationDenied
	}
	assignment, err := relaypolicy.ReadRelayOperator(ctx, tx, issuer)
	if err != nil || assignment.Retired || assignment.Revision != record.issuerRevision || !assignment.Scopes.Has(relayInvitationScopes) {
		return relayInvitationRecord{}, errRelayInvitationDenied
	}
	return record, nil
}

func (handler *relayInvitationRedeemer) redeem(ctx context.Context, request relayInvitationUseRequest) (relayInvitationUseResult, error) {
	gate := handler.gate
	// Denied proofs cannot acquire the room fence or cause Host IPC.
	if err := gate.authorityTransaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, err := handler.verifyUse(ctx, tx, request)
		return err
	}); err != nil {
		return relayInvitationUseResult{}, err
	}
	if !handler.rate.allowNewContact(relayRequestDevice{profile: request.roster.profileID, device: request.device}) {
		return relayInvitationUseResult{}, errRelayRequestRate
	}
	held, observation, release, err := gate.holdInvitationAuthority(ctx)
	if err != nil {
		return relayInvitationUseResult{}, err
	}
	defer release()
	var record relayInvitationRecord
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		record, err = handler.verifyUse(ctx, tx, request)
		return err
	})
	if err != nil {
		return relayInvitationUseResult{}, err
	}
	result := relayInvitationUseResult{RelayID: request.scope.RelayID, GenerationID: request.scope.GenerationID,
		GrantID: record.ID, GrantExpiresMS: record.GrantExpiresMS}
	if record.State == relayInvitationRedeemed {
		return result, nil
	}
	if err := gate.invitationIntake(); err != nil {
		return relayInvitationUseResult{}, err
	}
	operation, err := randomHex(32)
	if err != nil {
		return relayInvitationUseResult{}, err
	}
	stamp := gate.clock()
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := verifyRelayWriteBoundary(ctx, tx, []string{relayInvitationTable, "relay_admission_grants", "relay_server_authority"}, true); err != nil {
			return err
		}
		current, err := handler.verifyUse(ctx, tx, request)
		if err != nil || current != record {
			return errRelayInvitationDenied
		}
		err = relaypolicy.IssueGrant(ctx, tx, stamp, *gate.operatorAccess, relaypolicy.GrantRequest{
			ID: record.ID, ProfileID: record.ProfileID, Source: relaypolicy.OperatorGrant, ExpiresAt: time.UnixMilli(record.GrantExpiresMS),
		})
		if err != nil {
			return err
		}
		return finishRelayInvitation(ctx, tx, request.scope, record.ID, relayInvitationRedeemed, request.device)
	})
	if err != nil {
		return relayInvitationUseResult{}, err
	}
	gate.recordOperation(relayOperationGrantIssued, 1)
	return result, nil
}
