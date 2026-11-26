package main

import (
	"context"
	"crypto/hmac"
	"encoding/hex"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayHostResetAuthorize      = "authorize"
	relayHostResetFinalize       = "finalize"
	relayHostResetRequestDomain  = "pawtalk-relay-host-reset-request-v1"
	relayHostResetResponseDomain = "pawtalk-relay-host-reset-response-v1"
)

type relayHostResetRequest struct {
	relayHostBinding
	Nonce              string                 `json:"nonce"`
	Action             string                 `json:"action"`
	PreviousRelayID    string                 `json:"previousRelayId"`
	PreviousGeneration string                 `json:"previousGeneration"`
	Head               relayHostAuthorityHead `json:"head"`
	IssuedAtMS         int64                  `json:"issuedAtMs"`
	ExpiresAtMS        int64                  `json:"expiresAtMs"`
	MAC                string                 `json:"mac"`
}

func (request relayHostResetRequest) mac(secret [32]byte, domain string) ([]byte, error) {
	return relayHostMAC(secret, domain, request.Project, request.RelayID, request.Generation,
		request.RuntimeID, request.Nonce, request.Action, request.PreviousRelayID, request.PreviousGeneration,
		strconv.FormatInt(request.Head.Revision, 10), request.Head.Operation, request.Head.Digest,
		strconv.FormatInt(request.IssuedAtMS, 10), strconv.FormatInt(request.ExpiresAtMS, 10))
}

type exchangeRelayHostReset func(context.Context, relayHostResetRequest) (relayHostObservationResponse, error)

func queryRelayHostReset(ctx context.Context, binding relayHostBinding, previous relaypolicy.FriendCodeScope, approved relayHostAuthorityHead,
	action string, secret [32]byte, clock func() time.Time, exchange exchangeRelayHostReset) (verifiedRelayHostObservation, error) {
	denied := verifiedRelayHostObservation{}
	if !validRelayResetScope(binding, previous, approved) || (action != relayHostResetAuthorize && action != relayHostResetFinalize) ||
		secret == ([32]byte{}) || clock == nil || exchange == nil || ctx.Err() != nil {
		return denied, errRelayHostObservationDenied
	}
	deadline := time.Now().Add(relayHostObservationMaxMillis * time.Millisecond)
	nowMS := clock().UnixMilli()
	if nowMS <= 0 || nowMS > relayHostSafeInteger-relayHostObservationMaxMillis {
		return denied, errRelayHostObservationDenied
	}
	nonce, err := randomHex(32)
	if err != nil {
		return denied, err
	}
	request := relayHostResetRequest{relayHostBinding: binding, Nonce: nonce, Action: action,
		PreviousRelayID: previous.RelayID, PreviousGeneration: previous.GenerationID, Head: approved,
		IssuedAtMS: nowMS, ExpiresAtMS: nowMS + relayHostObservationMaxMillis}
	mac, err := request.mac(secret, relayHostResetRequestDomain)
	if err != nil {
		return denied, err
	}
	request.MAC = hex.EncodeToString(mac)
	callCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	response, err := exchange(callCtx, request)
	if err != nil {
		return denied, err
	}
	if !validHexID(response.MAC, 64) {
		return denied, errRelayHostObservationDenied
	}
	payload, err := hex.DecodeString(response.MAC)
	if err != nil {
		return denied, errRelayHostObservationDenied
	}
	expected, err := request.mac(secret, relayHostResetResponseDomain)
	afterMS := clock().UnixMilli()
	if err != nil || !hmac.Equal(payload, expected) || callCtx.Err() != nil || !time.Now().Before(deadline) ||
		afterMS < nowMS || afterMS >= request.ExpiresAtMS {
		return denied, errRelayHostObservationDenied
	}
	return verifiedRelayHostObservation{binding: binding, head: approved, issuedAtMS: nowMS,
		expiresAtMS: request.ExpiresAtMS, deadline: deadline}, nil
}

func validRelayResetScope(binding relayHostBinding, previous relaypolicy.FriendCodeScope, approved relayHostAuthorityHead) bool {
	return binding.valid() && validHexID(previous.RelayID, 64) && validHexID(previous.GenerationID, 64) &&
		previous.GenerationID != binding.Generation && approved.valid() && approved.Revision == 1
}

// coordinateRelayGenerationReset runs inside an exclusive reset runtime after
// Manager has independently fenced the old runtime and isolated its payloads.
// It never requests a second destructive permission for an already installed
// target. If the final acknowledgement was lost, ordinary observation can
// authenticate the exact checkpoint independently.
func coordinateRelayGenerationReset(ctx context.Context, store *membershipStore, binding relayHostBinding,
	previous relaypolicy.FriendCodeScope, approved relayHostAuthorityHead, secret [32]byte, clock func() time.Time,
	exchange exchangeRelayHostReset, observe exchangeRelayHostObservation) error {
	return coordinateRelayReset(ctx, store, binding, previous, approved, secret, clock, exchange, observe, nil)
}

// The restored mode can only be used by the offline worker with a verified
// managed restore. The archive's local predecessor never authorizes the reset.
func coordinateRelayRestoredGenerationReset(ctx context.Context, store *membershipStore, binding relayHostBinding,
	previous relaypolicy.FriendCodeScope, approved relayHostAuthorityHead, source relayResetSource, secret [32]byte, clock func() time.Time,
	exchange exchangeRelayHostReset, observe exchangeRelayHostObservation) error {
	return coordinateRelayReset(ctx, store, binding, previous, approved, secret, clock, exchange, observe, &source)
}

func coordinateRelayReset(ctx context.Context, store *membershipStore, binding relayHostBinding,
	previous relaypolicy.FriendCodeScope, approved relayHostAuthorityHead, secret [32]byte, clock func() time.Time,
	exchange exchangeRelayHostReset, observe exchangeRelayHostObservation, source *relayResetSource) error {
	if store == nil || !validRelayResetScope(binding, previous, approved) ||
		secret == ([32]byte{}) || clock == nil || exchange == nil || observe == nil {
		return errRelayHostObservationDenied
	}
	authority := startupRelayAuthority(store, binding)
	if !authority.valid() {
		return errRelayHostObservationDenied
	}
	planned, err := planRelayGenesis(ctx, authority.scope, approved.Operation)
	if err != nil {
		return err
	}
	if planned != approved {
		return errRelayServerAuthorityMismatch
	}
	checkTarget := func(ctx context.Context) (bool, error) {
		if source != nil {
			return authority.hasRestoredResetTarget(ctx, approved)
		}
		return authority.hasResetTarget(ctx, previous, approved)
	}
	var committed bool
	if source != nil {
		current, err := authority.inspectRestoredResetSource(ctx, approved)
		if err != nil {
			return err
		}
		if current != *source {
			return errRelayServerAuthorityMismatch
		}
		committed = current.committed
	} else {
		committed, err = checkTarget(ctx)
		if err != nil {
			return err
		}
	}
	if committed {
		if err := observeRelayResetTarget(ctx, authority, binding, approved, secret, clock, observe, checkTarget); err == nil {
			return nil
		}
	} else {
		permit, err := queryRelayHostReset(ctx, binding, previous, approved, relayHostResetAuthorize, secret, clock, exchange)
		if err != nil {
			return err
		}
		writeCtx, cancel := context.WithDeadline(ctx, permit.deadline)
		err = authority.resetGenerationWithPermit(writeCtx, previous, approved, source, func() error {
			if !permit.matches(binding, authority.scope, approved, clock()) {
				return errRelayHostObservationDenied
			}
			return writeCtx.Err()
		})
		cancel()
		if err != nil {
			return err
		}
	}
	committed, err = checkTarget(ctx)
	if err != nil {
		return err
	}
	if !committed {
		return errRelayServerAuthorityMismatch
	}
	if _, err := queryRelayHostReset(ctx, binding, previous, approved, relayHostResetFinalize, secret, clock, exchange); err != nil {
		return err
	}
	return observeRelayResetTarget(ctx, authority, binding, approved, secret, clock, observe, checkTarget)
}

func observeRelayResetTarget(ctx context.Context, authority relayAuthorityDatabase, binding relayHostBinding,
	approved relayHostAuthorityHead, secret [32]byte, clock func() time.Time,
	observe exchangeRelayHostObservation, checkTarget func(context.Context) (bool, error)) error {
	proof, err := queryRelayHostObservation(ctx, binding, approved, secret, clock, observe)
	if err != nil {
		return err
	}
	committed, err := checkTarget(ctx)
	if err != nil {
		return err
	}
	if !committed || !proof.matches(binding, authority.scope, approved, clock()) {
		return errRelayHostObservationDenied
	}
	return nil
}
