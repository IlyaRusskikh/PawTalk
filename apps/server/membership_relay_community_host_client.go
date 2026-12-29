package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"time"
)

// The exchange is a pinned local Host transport. Callers must already hold the
// same SQLite writer transaction used to compute head. No stock launcher
// supplies this exchange or a pinned Host issuer yet.
type exchangeCommunityDisclosureHost func(context.Context, []byte) ([]byte, error)

func queryCommunityDisclosureHostObserve(ctx context.Context, scope relayCommunityAuthorityScope,
	runtimeID string, head relayCommunityAuthorityHead, requestDigest, proofNonce string,
	proofExpiresAtMS int64, secret [32]byte, public ed25519.PublicKey, clock func() time.Time,
	exchange exchangeCommunityDisclosureHost,
) (relayCommunityClientAttestation, error) {
	denied := relayCommunityClientAttestation{}
	if !scope.valid() || !validHexID(runtimeID, 32) || !head.valid() ||
		!validHexID(requestDigest, 64) || !validHexID(proofNonce, 64) ||
		secret == [32]byte{} || len(public) != ed25519.PublicKeySize ||
		clock == nil || exchange == nil || ctx.Err() != nil {
		return denied, errCommunityDisclosureHostWire
	}
	issuedAtMS := clock().UnixMilli()
	if issuedAtMS <= 0 || issuedAtMS > relayHostSafeInteger-relayHostObservationMaxMillis ||
		proofExpiresAtMS <= issuedAtMS {
		return denied, errCommunityDisclosureHostWire
	}
	expiresAtMS := min(issuedAtMS+relayHostObservationMaxMillis, proofExpiresAtMS)
	nonce, err := randomHex(32)
	if err != nil {
		return denied, errCommunityDisclosureHostWire
	}
	request, err := (relayCommunityHostRequest{Schema: 2, Action: "observe", Scope: scope,
		RuntimeID: runtimeID, Nonce: nonce, Head: &head, RequestDigest: requestDigest,
		ProofNonce: proofNonce, IssuedAtMS: issuedAtMS, ExpiresAtMS: expiresAtMS}).signed(secret)
	if err != nil {
		return denied, errCommunityDisclosureHostWire
	}
	requestWire, err := json.Marshal(struct {
		Operation string                    `json:"operation"`
		Request   relayCommunityHostRequest `json:"request"`
	}{Operation: "community-disclosure", Request: request})
	if err != nil {
		return denied, errCommunityDisclosureHostWire
	}
	callCtx, cancel := context.WithDeadline(ctx, time.Now().Add(time.Duration(expiresAtMS-issuedAtMS)*time.Millisecond))
	defer cancel()
	responseWire, err := exchange(callCtx, requestWire)
	if err != nil || callCtx.Err() != nil {
		return denied, errCommunityDisclosureHostWire
	}
	response, err := decodeRelayCommunityHostResponse(responseWire)
	if err != nil || !request.verifyObserveResponse(secret, public, response, clock().UnixMilli()) {
		return denied, errCommunityDisclosureHostWire
	}
	return *response.Attestation, nil
}
