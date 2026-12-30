//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

var errWindowsCommunityDisclosureHost = errors.New("Windows Community disclosure Host request denied")

type windowsCommunityDisclosureHostRequest struct {
	Schema        int                             `json:"schema"`
	Action        string                          `json:"action"`
	Scope         windowsCommunityDisclosureScope `json:"scope"`
	RuntimeID     string                          `json:"runtimeId"`
	Nonce         string                          `json:"nonce"`
	Head          *windowsCommunityDisclosureHead `json:"head,omitempty"`
	Committed     *windowsCommunityDisclosureHead `json:"committed,omitempty"`
	Predecessor   *windowsCommunityDisclosureHead `json:"predecessor,omitempty"`
	Successor     *windowsCommunityDisclosureHead `json:"successor,omitempty"`
	NextSequence  *int64                          `json:"nextSequence,omitempty"`
	OperationID   string                          `json:"operationId,omitempty"`
	RequestDigest string                          `json:"requestDigest,omitempty"`
	ProofNonce    string                          `json:"proofNonce,omitempty"`
	IssuedAtMS    int64                           `json:"issuedAtMs"`
	ExpiresAtMS   int64                           `json:"expiresAtMs"`
	MAC           string                          `json:"mac"`
}

func (request windowsCommunityDisclosureHostRequest) valid(binding windowsRelayWorkerBinding, now int64) bool {
	validHead := func(head *windowsCommunityDisclosureHead) bool {
		return head != nil && head.Sequence > 0 && head.Sequence <= 9007199254740991 &&
			windowsRelayLaunchHex(head.OperationID, 64) && windowsRelayLaunchHex(head.AuthorityDigest, 64)
	}
	if request.Schema != 2 || request.Scope.Project != binding.Project ||
		request.Scope.RelayID != binding.RelayID || request.Scope.GenerationID != binding.Generation ||
		!windowsRelayLaunchHex(request.Scope.ServerID, 32) ||
		!windowsRelayLaunchHex(request.Scope.CutoverDigest, 64) ||
		request.RuntimeID != binding.RuntimeID || !windowsRelayLaunchHex(request.Nonce, 64) ||
		!windowsRelayLaunchHex(request.MAC, 64) || request.IssuedAtMS < 1 ||
		request.IssuedAtMS > now || now >= request.ExpiresAtMS ||
		request.ExpiresAtMS > 9007199254740991 || request.ExpiresAtMS-request.IssuedAtMS > 5000 {
		return false
	}
	switch request.Action {
	case "activate", "beginRuntime", "beginMigration", "observe":
		return validHead(request.Head) && request.Committed == nil && request.Predecessor == nil &&
			request.Successor == nil && request.NextSequence == nil &&
			(request.Action == "beginMigration" && windowsRelayLaunchHex(request.OperationID, 64) ||
				request.Action != "beginMigration" && request.OperationID == "") &&
			(request.Action != "observe" && request.RequestDigest == "" && request.ProofNonce == "" ||
				request.Action == "observe" && windowsRelayLaunchHex(request.RequestDigest, 64) &&
					windowsRelayLaunchHex(request.ProofNonce, 64))
	case "endRuntime":
		return validHead(request.Committed) && request.Head == nil && request.Predecessor == nil &&
			request.Successor == nil && request.NextSequence == nil && request.OperationID == "" &&
			request.RequestDigest == "" && request.ProofNonce == ""
	case "prepare":
		return validHead(request.Predecessor) && request.NextSequence != nil &&
			*request.NextSequence == request.Predecessor.Sequence+1 && *request.NextSequence <= 9007199254740991 &&
			windowsRelayLaunchHex(request.OperationID, 64) && request.OperationID != request.Predecessor.OperationID &&
			request.Head == nil && request.Committed == nil && request.Successor == nil &&
			request.RequestDigest == "" && request.ProofNonce == ""
	case "finalize":
		return validHead(request.Predecessor) && validHead(request.Successor) &&
			request.Successor.Sequence == request.Predecessor.Sequence+1 &&
			request.Successor.OperationID != request.Predecessor.OperationID && request.Head == nil &&
			request.Committed == nil && request.NextSequence == nil && request.OperationID == "" &&
			request.RequestDigest == "" && request.ProofNonce == ""
	}
	return false
}

func (request windowsCommunityDisclosureHostRequest) mac(secret [32]byte, reply bool) ([]byte, error) {
	phase := "request"
	if reply {
		phase = "response"
	}
	fields := []string{request.Action, request.Scope.Project, request.Scope.ServerID,
		request.Scope.CutoverDigest, request.Scope.RelayID, request.Scope.GenerationID,
		request.RuntimeID, request.Nonce}
	appendHead := func(head *windowsCommunityDisclosureHead) {
		fields = append(fields, strconv.FormatInt(head.Sequence, 10), head.OperationID, head.AuthorityDigest)
	}
	switch request.Action {
	case "activate", "beginRuntime", "beginMigration", "observe":
		appendHead(request.Head)
		if request.Action == "beginMigration" {
			fields = append(fields, request.OperationID)
		}
		if request.Action == "observe" {
			fields = append(fields, request.RequestDigest, request.ProofNonce)
		}
	case "endRuntime":
		appendHead(request.Committed)
	case "prepare":
		appendHead(request.Predecessor)
		fields = append(fields, strconv.FormatInt(*request.NextSequence, 10), request.OperationID)
	case "finalize":
		appendHead(request.Predecessor)
		appendHead(request.Successor)
	default:
		return nil, errWindowsCommunityDisclosureHost
	}
	fields = append(fields, strconv.FormatInt(request.IssuedAtMS, 10), strconv.FormatInt(request.ExpiresAtMS, 10))
	return windowsRelayHostFrameMAC(secret,
		"pawtalk-community-disclosure-host-"+request.Action+"-"+phase+"-v1", fields)
}

type windowsCommunityDisclosureHostEnvelope struct {
	Operation string                                `json:"operation"`
	Request   windowsCommunityDisclosureHostRequest `json:"request"`
}

func decodeWindowsCommunityDisclosureHostRequest(raw []byte, binding windowsRelayWorkerBinding,
	secret [32]byte, now time.Time) (windowsCommunityDisclosureHostRequest, error) {
	var denied windowsCommunityDisclosureHostRequest
	if len(raw) == 0 || len(raw) > 4096 || secret == [32]byte{} || rejectDuplicateJSON(raw) != nil {
		return denied, errWindowsCommunityDisclosureHost
	}
	var envelope windowsCommunityDisclosureHostEnvelope
	if json.Unmarshal(raw, &envelope) != nil || envelope.Operation != "community-disclosure" ||
		!envelope.Request.valid(binding, now.UnixMilli()) {
		return denied, errWindowsCommunityDisclosureHost
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(canonical, raw) {
		return denied, errWindowsCommunityDisclosureHost
	}
	expected, err := envelope.Request.mac(secret, false)
	provided, decodeErr := hex.DecodeString(envelope.Request.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(expected, provided) {
		return denied, errWindowsCommunityDisclosureHost
	}
	return envelope.Request, nil
}

func answerWindowsCommunityDisclosureHost(ctx context.Context, raw []byte, binding windowsRelayWorkerBinding,
	secret [32]byte, live func() bool, apply func(context.Context, windowsCommunityDisclosureHostRequest) error,
	observe ...func(context.Context, windowsCommunityDisclosureHostRequest) (windowsCommunityDisclosureAttestation, error),
) ([]byte, error) {
	if ctx.Err() != nil || live == nil || !live() || apply == nil {
		return nil, errWindowsCommunityDisclosureHost
	}
	request, err := decodeWindowsCommunityDisclosureHostRequest(raw, binding, secret, time.Now())
	if err != nil || !live() {
		return nil, errWindowsCommunityDisclosureHost
	}
	if request.Action == "observe" {
		if len(observe) != 1 || observe[0] == nil {
			return nil, errWindowsCommunityDisclosureHost
		}
		artifact, err := observe[0](ctx, request)
		if err != nil || !live() || ctx.Err() != nil || time.Now().UnixMilli() >= request.ExpiresAtMS ||
			artifact.Scope != request.Scope || artifact.Head != *request.Head ||
			artifact.RequestDigest != request.RequestDigest || artifact.ProofNonce != request.ProofNonce ||
			artifact.ExpiresAtMS != request.ExpiresAtMS {
			return nil, errWindowsCommunityDisclosureHost
		}
		return request.observeResponse(secret, artifact)
	}
	if apply(ctx, request) != nil || !live() || ctx.Err() != nil || time.Now().UnixMilli() >= request.ExpiresAtMS {
		return nil, errWindowsCommunityDisclosureHost
	}
	mac, err := request.mac(secret, true)
	if err != nil {
		return nil, errWindowsCommunityDisclosureHost
	}
	return json.Marshal(struct {
		Schema int    `json:"schema"`
		Action string `json:"action"`
		Nonce  string `json:"nonce"`
		MAC    string `json:"mac"`
	}{2, request.Action, request.Nonce, strings.ToLower(hex.EncodeToString(mac))})
}

func (owner *windowsRelayResidentOwner) handleCommunityDisclosureHost(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, raw []byte, live func() bool) ([]byte, error) {
	if owner == nil || active == nil || active.session == nil || live == nil || !live() {
		return nil, errWindowsCommunityDisclosureHost
	}
	session := active.session
	session.mu.Lock()
	issued, binding, secret := session.issued, session.binding, session.secret
	session.mu.Unlock()
	if !issued || secret == [32]byte{} {
		return nil, errWindowsCommunityDisclosureHost
	}
	return answerWindowsCommunityDisclosureHost(ctx, raw, binding, secret, live,
		func(call context.Context, request windowsCommunityDisclosureHostRequest) error {
			lease, err := acquireWindowsRelayHostOperationLock(call, owner.root)
			if err != nil {
				return errWindowsCommunityDisclosureHost
			}
			defer lease.close()
			identity, err := localWindowsRelaySystem()
			if err != nil || !live() {
				return errWindowsCommunityDisclosureHost
			}
			journal, err := newWindowsCommunityDisclosureJournal(lease.control, identity)
			if err != nil {
				return errWindowsCommunityDisclosureHost
			}
			verify := func(ctx context.Context, scope windowsCommunityDisclosureScope,
				head windowsCommunityDisclosureHead) error {
				if !live() {
					return errWindowsCommunityDisclosureHost
				}
				if err := active.verifyDisclosureProjection(ctx, scope, head); err != nil || !live() {
					return errWindowsCommunityDisclosureHost
				}
				return nil
			}
			verifyLegacy := func(ctx context.Context, scope windowsCommunityDisclosureScope,
				head windowsCommunityDisclosureHead) error {
				if !live() || active.verifyDisclosureProjection(ctx, scope, head, true) != nil || !live() {
					return errWindowsCommunityDisclosureHost
				}
				return nil
			}
			if err := journal.transition(call, lease, request, verify, verifyLegacy); err != nil || !live() {
				return errWindowsCommunityDisclosureHost
			}
			return nil
		}, func(call context.Context, request windowsCommunityDisclosureHostRequest) (windowsCommunityDisclosureAttestation, error) {
			return owner.observeCommunityDisclosureHost(call, active, request, live)
		})
}

func (owner *windowsRelayResidentOwner) observeCommunityDisclosureHost(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, request windowsCommunityDisclosureHostRequest,
	live func() bool) (windowsCommunityDisclosureAttestation, error) {
	var denied windowsCommunityDisclosureAttestation
	if owner == nil || active == nil || ctx.Err() != nil || live == nil || !live() ||
		request.Action != "observe" || request.Head == nil {
		return denied, errWindowsCommunityDisclosureHost
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return denied, errWindowsCommunityDisclosureHost
	}
	defer lease.close()
	identity, err := localWindowsRelaySystem()
	if err != nil || !live() {
		return denied, errWindowsCommunityDisclosureHost
	}
	journal, err := newWindowsCommunityDisclosureJournal(lease.control, identity)
	if err != nil {
		return denied, errWindowsCommunityDisclosureHost
	}
	record, err := journal.read()
	if err != nil || record.Phase != "clean" || record.RuntimeID != request.RuntimeID ||
		record.Scope != request.Scope || !windowsCommunityDisclosureSameHead(record.Committed, request.Head) ||
		active.verifyDisclosureProjection(ctx, request.Scope, *request.Head) != nil || !live() {
		return denied, errWindowsCommunityDisclosureHost
	}
	seed, err := windowsCommunityDisclosureReadIssuer(lease.control, identity)
	if err != nil {
		return denied, errWindowsCommunityDisclosureHost
	}
	defer clear(seed)
	artifact, err := windowsCommunityDisclosureSign(request, seed, time.Now())
	if err != nil || !live() || ctx.Err() != nil {
		return denied, errWindowsCommunityDisclosureHost
	}
	return artifact, nil
}
