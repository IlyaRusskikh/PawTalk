package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCommunityDisclosureGuardProbeClosesWithDrainDirtyAndUnregister(t *testing.T) {
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}
	head := relayCommunityAuthorityHead{Sequence: 1, OperationID: strings.Repeat("5", 64), AuthorityDigest: strings.Repeat("6", 64)}
	guard := &communityDisclosureLedgerGuard{scope: scope, expected: head}
	live := true
	probe := &communityDisclosureGuardProbe{live: func() bool { return live }}
	if !probe.enable(guard, strings.Repeat("7", 32)) {
		t.Fatal("guard not enabled")
	}
	_, got, runtime, instance, ok := probe.snapshot()
	if !ok || got != head || runtime != strings.Repeat("7", 32) || !validHexID(instance, 64) {
		t.Fatal("live guard unavailable")
	}
	guard.mu.Lock() // BeforeCommit holds this across Host PREPARE/FINALIZE.
	if _, _, _, _, ok := probe.snapshot(); ok {
		guard.mu.Unlock()
		t.Fatal("busy guard answered a Host challenge")
	}
	guard.mu.Unlock()
	live = false
	if _, _, _, _, ok := probe.snapshot(); ok {
		t.Fatal("draining guard still available")
	}
	live = true
	guard.UnobservedCommit(nil)
	if _, _, _, _, ok := probe.snapshot(); ok {
		t.Fatal("dirty guard still available")
	}
	probe.disable()
	if _, _, _, _, ok := probe.snapshot(); ok {
		t.Fatal("unregistered guard still available")
	}
	if probe.enable(guard, strings.Repeat("8", 32)) {
		t.Fatal("dirty guard re-enabled")
	}
}

func TestCommunityGuardStatusOfferBindsFreshNonceAndDomain(t *testing.T) {
	var first, second [33]byte
	first[0], second[0], first[1], second[1] = relayCommunityGuardLiveOffer, relayCommunityGuardLiveOffer, 1, 2
	if offer, ok := relayRuntimeStatusOffer(first[:]); !ok || offer != relayCommunityGuardLiveOffer {
		t.Fatal("guard offer rejected")
	}
	secret := [32]byte{1}
	binding := relayHostBinding{Project: "pawtalk-012345abcdef", RelayID: strings.Repeat("1", 64), Generation: strings.Repeat("2", 64), RuntimeID: strings.Repeat("3", 32)}
	head := relayHostAuthorityHead{Revision: 1, Operation: strings.Repeat("4", 64), Digest: strings.Repeat("5", 64)}
	body := []byte(`{"scope":"guard"}`)
	a, err := relayRuntimeStatusMAC(secret, binding, head, relayCommunityGuardLiveOffer, first[:], body)
	if err != nil {
		t.Fatal(err)
	}
	b, err := relayRuntimeStatusMAC(secret, binding, head, relayCommunityGuardLiveOffer, second[:], body)
	if err != nil || bytes.Equal(a, b) {
		t.Fatal("guard nonce replay had same MAC")
	}
	c, err := relayRuntimeStatusMAC(secret, binding, head, relayOperationsOffer, first[:], body)
	if err != nil || bytes.Equal(a, c) {
		t.Fatal("guard MAC reused operations domain")
	}
}

func TestCommunityGuardStatusOfferRejectsBusyGuardBeforeSQLiteRead(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}
	head := relayCommunityAuthorityHead{Sequence: 1, OperationID: strings.Repeat("5", 64), AuthorityDigest: strings.Repeat("6", 64)}
	guard := &communityDisclosureLedgerGuard{scope: scope, expected: head}
	probe := &communityDisclosureGuardProbe{live: func() bool { return true }}
	if !probe.enable(guard, strings.Repeat("7", 32)) {
		t.Fatal("guard not enabled")
	}
	guard.mu.Lock() // A writer holds this while waiting for Host PREPARE/FINALIZE.
	defer guard.mu.Unlock()
	challenge := make([]byte, 33)
	challenge[0], challenge[1] = relayCommunityGuardLiveOffer, 1
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, _, err := collectRelayPrivateStatusReply(ctx, relayDeviceMailbox{
			gate:                     &relayAuthorityGate{authority: relayAuthorityDatabase{db: db}},
			communityDisclosureProbe: probe,
		}, nil, challenge, func() bool { return true })
		result <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, errRelayHostObservationDenied) {
			t.Fatalf("busy guard returned %v", err)
		}
	case <-time.After(750 * time.Millisecond):
		t.Fatal("status blocked on SQLite while writer held guard and Host lock")
	}
}
