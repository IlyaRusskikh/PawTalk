package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayV2BudgetLiveReadV8BindsExactApproval(t *testing.T) {
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	v1ID, err := relaypolicy.DeviceMailboxBrokerStreamID(scope)
	if err != nil {
		t.Fatal(err)
	}
	v2ID, err := relaypolicy.DeviceMailboxBrokerStreamV2ID(scope)
	if err != nil {
		t.Fatal(err)
	}
	v1 := relaypolicy.DeviceMailboxBrokerBudget{StreamID: v1ID, MaxRecords: 12, MaxBytes: 1200,
		PayloadOverheadBytes: 10, MarkerBytes: 8}
	v2 := relaypolicy.DeviceMailboxBrokerBudget{StreamID: v2ID, MaxRecords: 4, MaxBytes: 400,
		PayloadOverheadBytes: 10, MarkerBytes: 8}
	approved := relaypolicy.DeviceMailboxBudgetSplitApproval{PreviousV1: v1, NextV1: v1, V2: v2,
		MailboxBytes: 1600, QueueMaxReservations: 10, QueueMaxRetainedReservations: 16,
		QueueMaxReservedBytes: 600, FirstContactBytes: 200, TotalStoreBytes: 1800}
	approved.DecisionDigest, err = relaypolicy.DeviceMailboxBudgetSplitDigest(scope, approved)
	if err != nil {
		t.Fatal(err)
	}
	toWire := func(b relaypolicy.DeviceMailboxBrokerBudget) relayV2BudgetWire {
		return relayV2BudgetWire{StreamID: b.StreamID,
			MaxRecords: strconv.FormatInt(b.MaxRecords, 10), MaxBytes: strconv.FormatInt(b.MaxBytes, 10),
			PayloadOverheadBytes: strconv.FormatInt(b.PayloadOverheadBytes, 10),
			MarkerBytes:          strconv.FormatInt(b.MarkerBytes, 10)}
	}
	policy := relayV2PolicyWire{PreviousV1: toWire(v1), NextV1: toWire(v1), V2: toWire(v2),
		MailboxBytes: "1600", QueueMaxReservations: "10", QueueMaxRetainedReservations: "16",
		QueueMaxReservedBytes: "600", FirstContactBytes: "200", TotalStoreBytes: "1800",
		AuthorityEvidenceBytes: "0"}
	policyWire, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	physical, err := relayV2PhysicalConfigDigest(approved.DecisionDigest, 4096)
	if err != nil {
		t.Fatal(err)
	}
	binding := relayHostBinding{Project: "pawtalk-000000000001", RelayID: scope.RelayID,
		Generation: scope.GenerationID, RuntimeID: strings.Repeat("c", 32)}
	head := relayHostAuthorityHead{Revision: 8, Operation: strings.Repeat("d", 64), Digest: strings.Repeat("e", 64)}
	var key [32]byte
	key[0] = 1
	clock := func() time.Time { return time.UnixMilli(1800000000000) }
	broken := ""
	exchange := func(_ context.Context, wire []byte) ([]byte, error) {
		var envelope struct {
			Operation string                          `json:"operation"`
			Request   relayV2BrokerStatusBeginRequest `json:"request"`
		}
		if json.Unmarshal(wire, &envelope) != nil || envelope.Operation != relayV2BudgetLiveReadOperation ||
			envelope.Request.Head != head {
			t.Fatal("wrong exact F8 Host request")
		}
		request := envelope.Request
		want, macErr := relayHostMAC(key, append([]string{relayV2BudgetLiveReadRequestDomain}, request.fields()...)...)
		if macErr != nil || request.MAC != hex.EncodeToString(want) {
			t.Fatal("unauthenticated F8 Host request")
		}
		result := relayV2BudgetLiveReadResponse{Version: 1, Nonce: request.Nonce, Head: head,
			Policy: policyWire, PolicyDigest: approved.DecisionDigest,
			MaxEnvelopeBytes: "4096", PhysicalDigest: physical}
		if broken == "digest" {
			result.PolicyDigest = strings.Repeat("f", 64)
		}
		if broken == "physical" {
			result.PhysicalDigest = strings.Repeat("f", 64)
		}
		fields := append(request.fields(), result.PolicyDigest, result.MaxEnvelopeBytes, result.PhysicalDigest)
		mac, macErr := relayHostMAC(key, append([]string{relayV2BudgetLiveReadResponseDomain}, fields...)...)
		if macErr != nil {
			t.Fatal(macErr)
		}
		result.MAC = hex.EncodeToString(mac)
		return json.Marshal(result)
	}
	read, envelope, err := queryRelayV2BudgetLivePolicyV8(t.Context(), binding, head,
		scope, key, exchange, clock)
	if err != nil || read != approved || envelope != 4096 {
		t.Fatalf("exact Host approval: %v %d", err, envelope)
	}
	for _, variant := range []string{"digest", "physical"} {
		broken = variant
		if _, _, err := queryRelayV2BudgetLivePolicyV8(t.Context(), binding, head,
			scope, key, exchange, clock); err == nil {
			t.Fatalf("accepted changed %s", variant)
		}
	}
}
