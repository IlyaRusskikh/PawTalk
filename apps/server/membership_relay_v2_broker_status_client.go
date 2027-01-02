package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type exchangeRelayV2BrokerStatus func(context.Context, []byte) ([]byte, error)

const relayV2BrokerStatusFrameLimit = 4096

// The ordinary Relay runtime, not a second broker worker, owns this check.
// Both SQL reads bind the physical sample to the same current F7 head; Host
// independently checks its CLEAN7 floor and pinned process for each exchange.
func (gate *relayAuthorityGate) confirmRelayV2LiveBrokerStatus(ctx context.Context,
	head relayHostAuthorityHead, approved relaypolicy.DeviceMailboxBudgetSplitApproval,
	maxEnvelopeBytes int64, broker *embeddedRelayBroker, exchange exchangeRelayV2BrokerStatus) error {
	if gate == nil || gate.authority.protocol != 7 || gate.runtime == nil || gate.runtime.store == nil ||
		gate.runtime.authorityUncertain || gate.runtime.store.db != gate.authority.db ||
		gate.runtime.scope != gate.authority.scope || !gate.authority.valid() || !head.valid() {
		return errRelayV2BrokerStatus
	}
	binding := gate.runtime.hostBinding(gate.project)
	first, err := verifyStoppedRelayV2BrokerVerifySQL(ctx, gate.authority.db, gate.authority.scope, head, approved)
	if err != nil {
		return errRelayV2BrokerStatus
	}
	if err := requestRelayV2BrokerLiveStatus(ctx, binding, head, gate.secret, gate.authority.scope,
		approved, maxEnvelopeBytes, first, broker, exchange, gate.clock); err != nil {
		return errRelayV2BrokerStatus
	}
	_, err = verifyStoppedRelayV2BrokerVerifySQL(ctx, gate.authority.db, gate.authority.scope, head, approved)
	if err != nil {
		return errRelayV2BrokerStatus
	}
	return nil
}

// F8 first reads the exact retained Host approval. Runtime queue limits are
// intentionally insufficient to reconstruct that stopped operator decision.
func (gate *relayAuthorityGate) confirmRelayV2LiveBrokerStatusV8(ctx context.Context,
	head relayHostAuthorityHead, broker *embeddedRelayBroker,
	exchange exchangeRelayV2BrokerStatus) error {
	if gate == nil || gate.authority.protocol != 8 || gate.runtime == nil ||
		gate.runtime.store == nil || gate.runtime.authorityUncertain ||
		gate.runtime.store.db != gate.authority.db ||
		gate.runtime.scope != gate.authority.scope || !gate.authority.valid() ||
		!head.valid() || broker == nil || exchange == nil || gate.clock == nil {
		return errRelayV2BrokerStatus
	}
	binding := gate.runtime.hostBinding(gate.project)
	approved, maxEnvelope, err := queryRelayV2BudgetLivePolicyV8(ctx, binding,
		head, gate.authority.scope, gate.secret, exchange, gate.clock)
	if err != nil {
		return errRelayV2BrokerStatus
	}
	first, err := verifyStoppedRelayBrokerVerifySQL(ctx, gate.authority.db,
		gate.authority.scope, head, approved, 8)
	if err != nil {
		return errRelayV2BrokerStatus
	}
	if err := requestRelayV2BrokerLiveStatus(ctx, binding, head, gate.secret,
		gate.authority.scope, approved, maxEnvelope, first, broker, exchange,
		gate.clock); err != nil {
		return errRelayV2BrokerStatus
	}
	_, err = verifyStoppedRelayBrokerVerifySQL(ctx, gate.authority.db,
		gate.authority.scope, head, approved, 8)
	if err != nil {
		return errRelayV2BrokerStatus
	}
	return nil
}

// Host gives a one-use challenge before the live broker is sampled. A valid
// finish receipt authorizes only the Host's next one-use decision observation;
// this function never opens a Relay route or signs a decision proof.
func requestRelayV2BrokerLiveStatus(ctx context.Context, binding relayHostBinding, head relayHostAuthorityHead,
	secret [32]byte, scope relaypolicy.FriendCodeScope, approved relaypolicy.DeviceMailboxBudgetSplitApproval,
	maxEnvelopeBytes int64, first relaypolicy.FirstContactBrokerBudget, broker *embeddedRelayBroker,
	exchange exchangeRelayV2BrokerStatus, now func() time.Time) error {
	if ctx == nil || ctx.Err() != nil || !binding.valid() || !head.valid() || secret == [32]byte{} ||
		binding.RelayID != scope.RelayID || binding.Generation != scope.GenerationID ||
		broker == nil || exchange == nil || now == nil {
		return errRelayV2BrokerStatus
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return errRelayV2BrokerStatus
	}
	issued := now().UnixMilli()
	if issued <= 0 || issued > relayHostSafeInteger-relayHostObservationMaxMillis {
		return errRelayV2BrokerStatus
	}
	begin := relayV2BrokerStatusBeginRequest{Version: 1, Binding: binding, Head: head,
		Nonce: hex.EncodeToString(random[:]), IssuedAtMS: issued,
		ExpiresAtMS: issued + relayHostObservationMaxMillis}
	beginMAC, err := begin.mac(secret)
	if err != nil {
		return errRelayV2BrokerStatus
	}
	begin.MAC = hex.EncodeToString(beginMAC)
	beginWire, err := json.Marshal(struct {
		Operation string                          `json:"operation"`
		Request   relayV2BrokerStatusBeginRequest `json:"request"`
	}{relayV2BrokerStatusBeginOperation, begin})
	if err != nil || len(beginWire) > relayV2BrokerStatusFrameLimit {
		return errRelayV2BrokerStatus
	}
	beginReply, err := exchange(ctx, beginWire)
	if err != nil || len(beginReply) == 0 || len(beginReply) > relayV2BrokerStatusFrameLimit {
		return errRelayV2BrokerStatus
	}
	object, err := decodeRelayDenyPolicyObject(beginReply, "version", "nonce", "challenge", "expiresAtMs", "mac")
	if err != nil || len(object) != 5 {
		return errRelayV2BrokerStatus
	}
	var challenge relayV2BrokerStatusBeginResponse
	if json.Unmarshal(beginReply, &challenge) != nil || !challenge.verify(secret, begin) ||
		now().UnixMilli() >= challenge.ExpiresAtMS {
		return errRelayV2BrokerStatus
	}
	physicalDigest, err := broker.observeRelayV2PhysicalConfig(ctx, scope, approved, maxEnvelopeBytes, first)
	if err != nil || now().UnixMilli() >= challenge.ExpiresAtMS {
		return errRelayV2BrokerStatus
	}
	finish := relayV2BrokerStatusFinishRequest{Version: 1, Binding: binding, Head: head,
		Nonce: begin.Nonce, Challenge: challenge.Challenge, IssuedAtMS: begin.IssuedAtMS,
		ExpiresAtMS: challenge.ExpiresAtMS, PhysicalDigest: physicalDigest, BrokerReady: true}
	finishMAC, err := finish.mac(secret)
	if err != nil {
		return errRelayV2BrokerStatus
	}
	finish.MAC = hex.EncodeToString(finishMAC)
	finishWire, err := json.Marshal(struct {
		Operation string                           `json:"operation"`
		Request   relayV2BrokerStatusFinishRequest `json:"request"`
	}{relayV2BrokerStatusFinishOperation, finish})
	if err != nil || len(finishWire) > relayV2BrokerStatusFrameLimit {
		return errRelayV2BrokerStatus
	}
	finishReply, err := exchange(ctx, finishWire)
	if err != nil || len(finishReply) == 0 || len(finishReply) > relayV2BrokerStatusFrameLimit {
		return errRelayV2BrokerStatus
	}
	object, err = decodeRelayDenyPolicyObject(finishReply, "version", "nonce", "challenge", "physicalDigest", "brokerReady", "mac")
	if err != nil || len(object) != 6 {
		return errRelayV2BrokerStatus
	}
	var ready relayV2BrokerStatusFinishResponse
	if json.Unmarshal(finishReply, &ready) != nil || !ready.verify(secret, finish) ||
		now().UnixMilli() >= challenge.ExpiresAtMS {
		return errRelayV2BrokerStatus
	}
	return nil
}
