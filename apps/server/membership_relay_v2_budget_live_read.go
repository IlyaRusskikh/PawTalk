package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayV2BudgetLiveReadOperation      = "relay-v2-budget-live-read-v8"
	relayV2BudgetLiveReadRequestDomain  = "pawtalk-relay-v2-budget-live-read-request-v8"
	relayV2BudgetLiveReadResponseDomain = "pawtalk-relay-v2-budget-live-read-response-v8"
)

// The approved policy remains Host-owned. This read only returns that exact
// authenticated stopped policy to the pinned runtime for a fresh broker check.
type relayV2BudgetLiveReadResponse struct {
	Version          int                    `json:"version"`
	Nonce            string                 `json:"nonce"`
	Head             relayHostAuthorityHead `json:"head"`
	Policy           json.RawMessage        `json:"policy"`
	PolicyDigest     string                 `json:"policyDigest"`
	MaxEnvelopeBytes string                 `json:"maxEnvelopeBytes"`
	PhysicalDigest   string                 `json:"physicalDigest"`
	MAC              string                 `json:"mac"`
}

func queryRelayV2BudgetLivePolicyV8(ctx context.Context, binding relayHostBinding,
	head relayHostAuthorityHead, scope relaypolicy.FriendCodeScope, secret [32]byte,
	exchange exchangeRelayV2BrokerStatus, now func() time.Time,
) (relaypolicy.DeviceMailboxBudgetSplitApproval, int64, error) {
	var denied relaypolicy.DeviceMailboxBudgetSplitApproval
	if ctx == nil || ctx.Err() != nil || !binding.valid() || !head.valid() ||
		binding.RelayID != scope.RelayID || binding.Generation != scope.GenerationID ||
		secret == [32]byte{} || exchange == nil || now == nil {
		return denied, 0, errRelayV2BrokerStatus
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return denied, 0, errRelayV2BrokerStatus
	}
	issued := now().UnixMilli()
	if issued <= 0 || issued > relayHostSafeInteger-relayHostObservationMaxMillis {
		return denied, 0, errRelayV2BrokerStatus
	}
	request := relayV2BrokerStatusBeginRequest{Version: 1, Binding: binding, Head: head,
		Nonce: hex.EncodeToString(random[:]), IssuedAtMS: issued,
		ExpiresAtMS: issued + relayHostObservationMaxMillis}
	fields := request.fields()
	mac, err := relayHostMAC(secret, append([]string{relayV2BudgetLiveReadRequestDomain}, fields...)...)
	if err != nil {
		return denied, 0, errRelayV2BrokerStatus
	}
	request.MAC = hex.EncodeToString(mac)
	wire, err := json.Marshal(struct {
		Operation string                          `json:"operation"`
		Request   relayV2BrokerStatusBeginRequest `json:"request"`
	}{relayV2BudgetLiveReadOperation, request})
	if err != nil || len(wire) > relayV2BrokerStatusFrameLimit {
		return denied, 0, errRelayV2BrokerStatus
	}
	reply, err := exchange(ctx, wire)
	if err != nil || len(reply) == 0 || len(reply) > relayV2BrokerStatusFrameLimit ||
		now().UnixMilli() >= request.ExpiresAtMS {
		return denied, 0, errRelayV2BrokerStatus
	}
	object, err := decodeRelayDenyPolicyObject(reply, "version", "nonce", "head", "policy",
		"policyDigest", "maxEnvelopeBytes", "physicalDigest", "mac")
	if err != nil || len(object) != 8 {
		return denied, 0, errRelayV2BrokerStatus
	}
	var result relayV2BudgetLiveReadResponse
	if json.Unmarshal(reply, &result) != nil || result.Version != 1 || result.Nonce != request.Nonce ||
		result.Head != head || !validHexID(result.PolicyDigest, 64) ||
		!validHexID(result.PhysicalDigest, 64) || !validHexID(result.MAC, 64) {
		return denied, 0, errRelayV2BrokerStatus
	}
	approved, err := parseRelayV2BudgetPolicy(result.Policy, result.PolicyDigest, scope)
	if err != nil {
		return denied, 0, errRelayV2BrokerStatus
	}
	maxEnvelope, err := relayV2Decimal(result.MaxEnvelopeBytes)
	if err != nil {
		return denied, 0, errRelayV2BrokerStatus
	}
	physical, err := relayV2PhysicalConfigDigest(result.PolicyDigest, maxEnvelope)
	if err != nil || physical != result.PhysicalDigest {
		return denied, 0, errRelayV2BrokerStatus
	}
	want, err := relayHostMAC(secret, append([]string{relayV2BudgetLiveReadResponseDomain},
		append(fields, result.PolicyDigest, strconv.FormatInt(maxEnvelope, 10), physical)...)...)
	actual, decodeErr := hex.DecodeString(result.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(actual, want) || ctx.Err() != nil {
		return denied, 0, errRelayV2BrokerStatus
	}
	return approved, maxEnvelope, nil
}
