package relaypolicy

import (
	"context"
	"strings"
	"testing"
	"time"
)

func typingTestAddress() TypingAddress {
	return TypingAddress{Relay: strings.Repeat("a", 64), Generation: strings.Repeat("1", 64),
		Conversation:  strings.Repeat("b", 64),
		SenderProfile: strings.Repeat("c", 64), SenderDevice: strings.Repeat("d", 64),
		ReceiverProfile: strings.Repeat("e", 64), ReceiverDevice: strings.Repeat("f", 64), RouteRevision: 1}
}

func TestTypingLaneExactSingleUseAndCrash(t *testing.T) {
	now := time.Now()
	lane := NewTypingLane(1, func() time.Time { return now })
	address := typingTestAddress()
	envelopeID := strings.Repeat("9", 64)
	challenge, receive, err := lane.RegisterWithChallenge(address, strings.Repeat("1", 32))
	if err != nil {
		t.Fatal(err)
	}
	if challenge != strings.Repeat("1", 32) {
		t.Fatal("receiver challenge changed")
	}
	if _, _, err := lane.Register(address); err == nil {
		t.Fatal("duplicate waiter")
	}
	if observed, err := lane.Lookup(address); err != nil || observed != challenge {
		t.Fatal("sender cannot find exact live challenge", err)
	}
	if _, err := lane.Lookup(TypingAddress{Relay: address.Relay, Generation: address.Generation,
		Conversation: address.Conversation, SenderProfile: address.SenderProfile, SenderDevice: address.SenderDevice,
		ReceiverProfile: address.ReceiverProfile, ReceiverDevice: address.ReceiverDevice, RouteRevision: 2}); err == nil {
		t.Fatal("different route revision found a challenge")
	}
	for _, changed := range []TypingAddress{
		{Relay: address.Relay, Generation: strings.Repeat("0", 64), Conversation: address.Conversation,
			SenderProfile: address.SenderProfile, SenderDevice: address.SenderDevice,
			ReceiverProfile: address.ReceiverProfile, ReceiverDevice: address.ReceiverDevice},
		{Relay: strings.Repeat("0", 64), Conversation: address.Conversation, SenderProfile: address.SenderProfile,
			Generation: address.Generation, SenderDevice: address.SenderDevice,
			ReceiverProfile: address.ReceiverProfile, ReceiverDevice: address.ReceiverDevice},
		{Relay: address.Relay, Generation: address.Generation, Conversation: strings.Repeat("0", 64), SenderProfile: address.SenderProfile,
			SenderDevice: address.SenderDevice, ReceiverProfile: address.ReceiverProfile, ReceiverDevice: address.ReceiverDevice},
		{Relay: address.Relay, Generation: address.Generation, Conversation: address.Conversation, SenderProfile: address.SenderProfile,
			SenderDevice: address.SenderDevice, ReceiverProfile: address.ReceiverProfile, ReceiverDevice: strings.Repeat("0", 64)},
		{Relay: address.Relay, Generation: address.Generation, Conversation: address.Conversation, SenderProfile: address.SenderProfile,
			SenderDevice: strings.Repeat("0", 64), ReceiverProfile: address.ReceiverProfile, ReceiverDevice: address.ReceiverDevice},
	} {
		changed.RouteRevision = address.RouteRevision
		if lane.Deliver(changed, challenge, envelopeID, []byte{2, 1}) == nil {
			t.Fatal("cross-scope delivery")
		}
	}
	if lane.Deliver(address, "wrong", envelopeID, []byte{2, 1}) == nil {
		t.Fatal("wrong challenge")
	}
	if lane.Deliver(address, challenge, envelopeID, []byte{2, 1}) != nil {
		t.Fatal("delivery failed")
	}
	if lane.Deliver(address, challenge, envelopeID, []byte{2, 1}) == nil {
		t.Fatal("duplicate delivery")
	}
	if _, err := lane.Lookup(address); err == nil {
		t.Fatal("delivered challenge remains available")
	}
	pulse, err := receive(context.Background())
	if err != nil || pulse.Challenge != challenge || pulse.EnvelopeID != envelopeID || len(pulse.Ciphertext) != 2 {
		t.Fatalf("receive: %+v %v", pulse, err)
	}
	if NewTypingLane(1, func() time.Time { return now }).Deliver(address, challenge, envelopeID, []byte{2, 1}) == nil {
		t.Fatal("pulse survived process-local lane replacement")
	}
}

func TestTypingLaneExpiryAndCancellation(t *testing.T) {
	now := time.Unix(100, 0)
	lane := NewTypingLane(1, func() time.Time { return now })
	address := typingTestAddress()
	challenge, receive, err := lane.Register(address)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(4 * time.Second)
	if lane.Deliver(address, challenge, strings.Repeat("9", 64), []byte{2}) == nil {
		t.Fatal("expired pulse")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := receive(ctx); err == nil {
		t.Fatal("expired receive")
	}
	if _, _, err := lane.Register(address); err != nil {
		t.Fatal("expired waiter retained", err)
	}
}
