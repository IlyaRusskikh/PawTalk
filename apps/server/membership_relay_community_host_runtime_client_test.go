package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCommunityDisclosureRuntimeClientBindsAllHostTransitions(t *testing.T) {
	scope := relayCommunityAuthorityScope{Project: "pawtalk-123456789abc", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}
	prior := relayCommunityAuthorityHead{Sequence: 1, OperationID: strings.Repeat("5", 64), AuthorityDigest: strings.Repeat("6", 64)}
	next := relayCommunityAuthorityHead{Sequence: 2, OperationID: strings.Repeat("7", 64), AuthorityDigest: strings.Repeat("8", 64)}
	var secret [32]byte
	secret[0] = 9
	clock := func() time.Time { return time.UnixMilli(1800000000000) }
	var actions []string
	client := communityDisclosureHostRuntimeClient{scope: scope, runtimeID: strings.Repeat("a", 32),
		secret: secret, clock: clock}
	client.exchange = func(_ context.Context, wire []byte) ([]byte, error) {
		var envelope struct {
			Operation string          `json:"operation"`
			Request   json.RawMessage `json:"request"`
		}
		if json.Unmarshal(wire, &envelope) != nil || envelope.Operation != "community-disclosure" {
			return nil, errors.New("unexpected Host operation")
		}
		request, err := decodeRelayCommunityHostRequest(envelope.Request)
		if err != nil || request.Scope != scope || request.RuntimeID != client.runtimeID {
			return nil, errors.New("unbound Host request")
		}
		mac, err := request.mac(secret, false)
		if err != nil || request.MAC != hex.EncodeToString(mac) {
			return nil, errors.New("unauthenticated Host request")
		}
		actions = append(actions, request.Action)
		if request.Action == "prepare" && (*request.NextSequence != next.Sequence ||
			request.OperationID != next.OperationID || *request.Predecessor != prior) {
			return nil, errors.New("wrong prepared transition")
		}
		if request.Action == "finalize" && (*request.Predecessor != prior || *request.Successor != next) {
			return nil, errors.New("wrong final transition")
		}
		responseMAC, _ := request.mac(secret, true)
		return json.Marshal(relayCommunityHostResponse{Schema: 2, Action: request.Action,
			Nonce: request.Nonce, MAC: hex.EncodeToString(responseMAC)})
	}
	ctx := context.Background()
	if err := client.begin(ctx, prior); err != nil {
		t.Fatal(err)
	}
	if err := client.prepare(ctx, prior, next.Sequence, next.OperationID); err != nil {
		t.Fatal(err)
	}
	if err := client.finalize(ctx, prior, next); err != nil {
		t.Fatal(err)
	}
	if err := client.end(ctx, next); err != nil {
		t.Fatal(err)
	}
	if strings.Join(actions, ",") != "beginRuntime,prepare,finalize,endRuntime" {
		t.Fatalf("unexpected Host actions: %v", actions)
	}
}

func TestCommunityDisclosureRuntimeClientRejectsBadHostReply(t *testing.T) {
	scope := relayCommunityAuthorityScope{Project: "pawtalk-123456789abc", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}
	head := relayCommunityAuthorityHead{Sequence: 1, OperationID: strings.Repeat("5", 64), AuthorityDigest: strings.Repeat("6", 64)}
	var secret [32]byte
	secret[0] = 9
	client := communityDisclosureHostRuntimeClient{scope: scope, runtimeID: strings.Repeat("a", 32),
		secret: secret, clock: func() time.Time { return time.UnixMilli(1800000000000) },
		exchange: func(_ context.Context, wire []byte) ([]byte, error) {
			var envelope struct {
				Request relayCommunityHostRequest `json:"request"`
			}
			if json.Unmarshal(wire, &envelope) != nil {
				return nil, errors.New("bad fixture")
			}
			return json.Marshal(relayCommunityHostResponse{Schema: 2, Action: envelope.Request.Action,
				Nonce: strings.Repeat("f", 64), MAC: strings.Repeat("0", 64)})
		}}
	if err := client.begin(context.Background(), head); !errors.Is(err, errCommunityDisclosureHostWire) {
		t.Fatalf("expected fail closed, got %v", err)
	}
	if err := client.prepare(context.Background(), head, 3, strings.Repeat("7", 64)); !errors.Is(err, errCommunityDisclosureHostWire) {
		t.Fatalf("invalid transition reached Host: %v", err)
	}
}

func TestCommunityDisclosureRuntimeClientActivationRequiresExactSignedHostReply(t *testing.T) {
	scope := relayCommunityAuthorityScope{Project: "pawtalk-123456789abc", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}
	head := relayCommunityAuthorityHead{Sequence: 1, OperationID: strings.Repeat("5", 64), AuthorityDigest: strings.Repeat("6", 64)}
	var secret [32]byte
	secret[0] = 9
	client := communityDisclosureHostRuntimeClient{scope: scope, runtimeID: strings.Repeat("a", 32),
		secret: secret, clock: time.Now}
	client.exchange = func(_ context.Context, wire []byte) ([]byte, error) {
		var envelope struct {
			Operation string          `json:"operation"`
			Request   json.RawMessage `json:"request"`
		}
		if json.Unmarshal(wire, &envelope) != nil || envelope.Operation != "community-disclosure" {
			return nil, errors.New("wrong activation envelope")
		}
		request, err := decodeRelayCommunityHostRequest(envelope.Request)
		if err != nil || request.Action != "activate" || request.Head == nil || *request.Head != head {
			return nil, errors.New("wrong activation request")
		}
		mac, err := request.mac(secret, true)
		if err != nil {
			return nil, err
		}
		return json.Marshal(relayCommunityHostResponse{Schema: 2, Action: "activate",
			Nonce: request.Nonce, MAC: hex.EncodeToString(mac)})
	}
	if err := client.activate(context.Background(), head); err != nil {
		t.Fatal(err)
	}
}

func TestCommunityDisclosureRuntimeClientRejectsExpiredTransitionReply(t *testing.T) {
	scope := relayCommunityAuthorityScope{Project: "pawtalk-123456789abc", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}
	head := relayCommunityAuthorityHead{Sequence: 1, OperationID: strings.Repeat("5", 64), AuthorityDigest: strings.Repeat("6", 64)}
	var secret [32]byte
	secret[0] = 9
	reads := 0
	client := communityDisclosureHostRuntimeClient{scope: scope, runtimeID: strings.Repeat("a", 32), secret: secret,
		clock: func() time.Time {
			reads++
			return time.UnixMilli(1800000000000 + int64(reads-1)*relayHostObservationMaxMillis)
		},
		exchange: func(_ context.Context, wire []byte) ([]byte, error) {
			var envelope struct {
				Request relayCommunityHostRequest `json:"request"`
			}
			if json.Unmarshal(wire, &envelope) != nil {
				return nil, errors.New("bad fixture")
			}
			mac, _ := envelope.Request.mac(secret, true)
			return json.Marshal(relayCommunityHostResponse{Schema: 2, Action: envelope.Request.Action,
				Nonce: envelope.Request.Nonce, MAC: hex.EncodeToString(mac)})
		}}
	if err := client.begin(context.Background(), head); !errors.Is(err, errCommunityDisclosureHostWire) {
		t.Fatalf("expired begin reply accepted: %v", err)
	}
	reads = 0
	if err := client.prepare(context.Background(), head, 2, strings.Repeat("7", 64)); !errors.Is(err, errCommunityDisclosureHostWire) {
		t.Fatalf("expired prepare reply accepted: %v", err)
	}
}
