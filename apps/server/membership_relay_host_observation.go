package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

var errRelayHostObservationDenied = errors.New("relay host authority observation unavailable")

const relayHostObservationMaxMillis = 5000
const relayHostSafeInteger = 1<<53 - 1

type relayHostBinding struct {
	Project    string `json:"project"`
	RelayID    string `json:"relayId"`
	Generation string `json:"generation"`
	RuntimeID  string `json:"runtimeId"`
}

func (binding relayHostBinding) valid() bool {
	return strings.HasPrefix(binding.Project, "pawtalk-") && validHexID(strings.TrimPrefix(binding.Project, "pawtalk-"), 12) &&
		validHexID(binding.RelayID, 64) && validHexID(binding.Generation, 64) && validHexID(binding.RuntimeID, 32)
}

type relayHostAuthorityHead struct {
	Revision  int64  `json:"revision"`
	Operation string `json:"operation"`
	Digest    string `json:"digest"`
}

func (head relayHostAuthorityHead) valid() bool {
	return head.Revision > 0 && head.Revision <= relayHostSafeInteger &&
		validHexID(head.Operation, 64) && validHexID(head.Digest, 64)
}

type relayHostObservationRequest struct {
	relayHostBinding
	Nonce       string                 `json:"nonce"`
	Head        relayHostAuthorityHead `json:"head"`
	IssuedAtMS  int64                  `json:"issuedAtMs"`
	ExpiresAtMS int64                  `json:"expiresAtMs"`
	MAC         string                 `json:"mac"`
}

type relayHostObservationResponse struct {
	MAC string `json:"mac"`
}

// Read exactly one response field. Struct unmarshalling silently accepts
// duplicate fields and case-insensitive names.
func decodeRelayHostReply(reply []byte) (relayHostObservationResponse, error) {
	denied := relayHostObservationResponse{}
	decoder := json.NewDecoder(bytes.NewReader(reply))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return denied, errRelayHostObservationDenied
	}
	token, err = decoder.Token()
	if err != nil || token != "mac" {
		return denied, errRelayHostObservationDenied
	}
	var mac string
	if err := decoder.Decode(&mac); err != nil || !validHexID(mac, 64) {
		return denied, errRelayHostObservationDenied
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') {
		return denied, errRelayHostObservationDenied
	}
	if _, err := decoder.Token(); err != io.EOF {
		return denied, errRelayHostObservationDenied
	}
	return relayHostObservationResponse{MAC: mac}, nil
}

func (request relayHostObservationRequest) mac(secret [32]byte, domain string) ([]byte, error) {
	return relayHostMAC(secret, domain, request.Project, request.RelayID, request.Generation,
		request.RuntimeID, request.Nonce, strconv.FormatInt(request.Head.Revision, 10),
		request.Head.Operation, request.Head.Digest, strconv.FormatInt(request.IssuedAtMS, 10),
		strconv.FormatInt(request.ExpiresAtMS, 10))
}

func relayHostMAC(secret [32]byte, fields ...string) ([]byte, error) {
	frame, err := signatureFrame(fields...)
	if err != nil {
		return nil, err
	}
	digest := hmac.New(sha256.New, secret[:])
	digest.Write(frame)
	return digest.Sum(nil), nil
}

// A snapshot proves what the Manager independently observed. It carries no
// delivery/send permission and cannot serialize a later authority transition.
type verifiedRelayHostObservation struct {
	binding     relayHostBinding
	head        relayHostAuthorityHead
	issuedAtMS  int64
	expiresAtMS int64
	deadline    time.Time // retains the process-local monotonic clock
}

func (observed verifiedRelayHostObservation) matches(binding relayHostBinding, scope relaypolicy.FriendCodeScope,
	head relayHostAuthorityHead, now time.Time) bool {
	nowMS := now.UnixMilli()
	return observed.binding == binding && observed.binding.RelayID == scope.RelayID &&
		observed.binding.Generation == scope.GenerationID && observed.head == head &&
		nowMS >= observed.issuedAtMS && nowMS < observed.expiresAtMS && time.Now().Before(observed.deadline)
}

func (runtime *relaySessionRuntime) hostBinding(project string) relayHostBinding {
	if runtime.hostProject != "" && project != runtime.hostProject {
		return relayHostBinding{}
	}
	return relayHostBinding{Project: project, RelayID: runtime.scope.RelayID,
		Generation: runtime.scope.GenerationID, RuntimeID: runtime.id}
}

// matchesHostObservation pins the independently verified observation to this
// live runtime and the caller's current authority head. Effects still need the
// generation fence held by their runtime adapter.
func (runtime *relaySessionRuntime) matchesHostObservation(project string, current relayHostAuthorityHead,
	observed verifiedRelayHostObservation) bool {
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	return !runtime.closed && observed.matches(runtime.hostBinding(project), runtime.scope, current, runtime.nowLocked())
}

type exchangeRelayHostObservation func(context.Context, relayHostObservationRequest) (relayHostObservationResponse, error)

// queryRelayHostObservation requires a fresh private per-runtime secret
// provisioned over trusted host transport. Never store it in Server data or
// snapshots. The exchange runs outside the SQLite writer and never sees the
// secret. A unique request challenges the live Manager each time.
func queryRelayHostObservation(ctx context.Context, binding relayHostBinding, head relayHostAuthorityHead,
	secret [32]byte, clock func() time.Time, exchange exchangeRelayHostObservation) (verifiedRelayHostObservation, error) {
	return queryRelayHostProof(ctx, binding, head, secret, clock, exchange,
		"pawtalk-relay-host-observation-request-v1", "pawtalk-relay-host-observation-response-v1")
}

func queryRelayHostGenesis(ctx context.Context, binding relayHostBinding, head relayHostAuthorityHead,
	secret [32]byte, clock func() time.Time, exchange exchangeRelayHostObservation) (verifiedRelayHostObservation, error) {
	if head.Revision != 1 {
		return verifiedRelayHostObservation{}, errRelayHostObservationDenied
	}
	return queryRelayHostProof(ctx, binding, head, secret, clock, exchange,
		"pawtalk-relay-host-genesis-request-v1", "pawtalk-relay-host-genesis-response-v1")
}

func queryRelayHostProof(ctx context.Context, binding relayHostBinding, head relayHostAuthorityHead,
	secret [32]byte, clock func() time.Time, exchange exchangeRelayHostObservation,
	requestDomain, responseDomain string) (verifiedRelayHostObservation, error) {
	if !binding.valid() || !head.valid() || secret == [32]byte{} || clock == nil || exchange == nil || ctx.Err() != nil {
		return verifiedRelayHostObservation{}, errRelayHostObservationDenied
	}
	deadline := time.Now().Add(relayHostObservationMaxMillis * time.Millisecond)
	nowMS := clock().UnixMilli()
	if nowMS <= 0 || nowMS > relayHostSafeInteger-relayHostObservationMaxMillis {
		return verifiedRelayHostObservation{}, errRelayHostObservationDenied
	}
	nonce, err := randomHex(32)
	if err != nil {
		return verifiedRelayHostObservation{}, err
	}
	request := relayHostObservationRequest{relayHostBinding: binding, Nonce: nonce, Head: head,
		IssuedAtMS: nowMS, ExpiresAtMS: nowMS + relayHostObservationMaxMillis}
	mac, err := request.mac(secret, requestDomain)
	if err != nil {
		return verifiedRelayHostObservation{}, err
	}
	request.MAC = hex.EncodeToString(mac)
	callCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	response, err := exchange(callCtx, request)
	if err != nil {
		return verifiedRelayHostObservation{}, err
	}
	if !validHexID(response.MAC, 64) || callCtx.Err() != nil {
		return verifiedRelayHostObservation{}, errRelayHostObservationDenied
	}
	proof, err := hex.DecodeString(response.MAC)
	if err != nil {
		return verifiedRelayHostObservation{}, errRelayHostObservationDenied
	}
	expected, err := request.mac(secret, responseDomain)
	if err != nil || !hmac.Equal(proof, expected) {
		return verifiedRelayHostObservation{}, errRelayHostObservationDenied
	}
	afterMS := clock().UnixMilli()
	if afterMS < request.IssuedAtMS || afterMS >= request.ExpiresAtMS {
		return verifiedRelayHostObservation{}, errRelayHostObservationDenied
	}
	return verifiedRelayHostObservation{binding: binding, head: head,
		issuedAtMS: request.IssuedAtMS, expiresAtMS: request.ExpiresAtMS, deadline: deadline}, nil
}
