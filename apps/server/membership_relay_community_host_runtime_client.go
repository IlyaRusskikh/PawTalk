package main

import (
	"context"
	"encoding/json"
	"time"
)

// communityDisclosureHostRuntimeClient sends authenticated transitions over
// the launcher's pinned local Host channel. Construction does not activate
// disclosure: the Server must first verify the committed SQLite projection,
// and the Host must independently verify it before beginRuntime/finalize.
type communityDisclosureHostRuntimeClient struct {
	scope     relayCommunityAuthorityScope
	runtimeID string
	secret    [32]byte
	clock     func() time.Time
	exchange  exchangeCommunityDisclosureHost
}

func (client communityDisclosureHostRuntimeClient) call(ctx context.Context, action string,
	head, committed, predecessor, successor *relayCommunityAuthorityHead, nextSequence *int64, operationID string,
) error {
	if ctx.Err() != nil || !client.scope.valid() || !validHexID(client.runtimeID, 32) ||
		client.secret == [32]byte{} || client.clock == nil || client.exchange == nil {
		return errCommunityDisclosureHostWire
	}
	issued := client.clock().UnixMilli()
	if issued < 1 || issued > relayHostSafeInteger-relayHostObservationMaxMillis {
		return errCommunityDisclosureHostWire
	}
	nonce, err := randomHex(32)
	if err != nil {
		return errCommunityDisclosureHostWire
	}
	request, err := (relayCommunityHostRequest{Schema: 2, Action: action, Scope: client.scope,
		RuntimeID: client.runtimeID, Nonce: nonce, Head: head, Committed: committed, Predecessor: predecessor,
		Successor: successor, NextSequence: nextSequence, OperationID: operationID,
		IssuedAtMS: issued, ExpiresAtMS: issued + relayHostObservationMaxMillis}).signed(client.secret)
	if err != nil {
		return errCommunityDisclosureHostWire
	}
	wire, err := json.Marshal(struct {
		Operation string                    `json:"operation"`
		Request   relayCommunityHostRequest `json:"request"`
	}{Operation: "community-disclosure", Request: request})
	if err != nil {
		return errCommunityDisclosureHostWire
	}
	callCtx, cancel := context.WithTimeout(ctx, relayHostObservationMaxMillis*time.Millisecond)
	defer cancel()
	responseWire, err := client.exchange(callCtx, wire)
	if err != nil || callCtx.Err() != nil || client.clock().UnixMilli() >= request.ExpiresAtMS {
		return errCommunityDisclosureHostWire
	}
	response, err := decodeRelayCommunityHostResponse(responseWire)
	if err != nil || !request.verifyResponse(client.secret, response) {
		return errCommunityDisclosureHostWire
	}
	return nil
}

func (client communityDisclosureHostRuntimeClient) begin(ctx context.Context, head relayCommunityAuthorityHead) error {
	return client.call(ctx, "beginRuntime", &head, nil, nil, nil, nil, "")
}

func (client communityDisclosureHostRuntimeClient) beginMigration(ctx context.Context,
	head relayCommunityAuthorityHead, operationID string) error {
	return client.call(ctx, "beginMigration", &head, nil, nil, nil, nil, operationID)
}

func (client communityDisclosureHostRuntimeClient) activate(ctx context.Context, head relayCommunityAuthorityHead) error {
	return client.call(ctx, "activate", &head, nil, nil, nil, nil, "")
}

func (client communityDisclosureHostRuntimeClient) prepare(ctx context.Context,
	predecessor relayCommunityAuthorityHead, nextSequence int64, operationID string) error {
	return client.call(ctx, "prepare", nil, nil, &predecessor, nil, &nextSequence, operationID)
}

func (client communityDisclosureHostRuntimeClient) finalize(ctx context.Context,
	predecessor, successor relayCommunityAuthorityHead) error {
	return client.call(ctx, "finalize", nil, nil, &predecessor, &successor, nil, "")
}

func (client communityDisclosureHostRuntimeClient) end(ctx context.Context, committed relayCommunityAuthorityHead) error {
	return client.call(ctx, "endRuntime", nil, &committed, nil, nil, nil, "")
}
