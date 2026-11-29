package main

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRelayFriendTargetRosterContinuity(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	signer := newTestMemberSigner(71)
	firstProof := signTestRelayRoster(t, signer.root, signer.device, verifiedRelayRoster{}, fixture.now)
	first := verifiedTestRelayRoster(t, firstProof)
	observeTestRelayRoster(t, fixture, first.profileID, firstProof, relayRosterAccepted, nil)
	fixture.now = fixture.now.Add(time.Minute)
	secondProof := signTestRelayRoster(t, signer.root, signer.device, first, fixture.now)
	second := verifiedTestRelayRoster(t, secondProof)
	observeTestRelayRoster(t, fixture, first.profileID, secondProof, relayRosterAccepted, nil)

	ctx := t.Context()
	tx := fixture.tx(t)
	defer tx.Rollback()
	current, err := loadRelayRoster(ctx, tx, fixture.scope, first.profileID)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []struct {
		revision int64
		head     string
	}{{0, ""}, {second.proof.Record.Revision, second.head}} {
		chain, err := friendTargetRosterChain(ctx, tx, fixture.scope, current, candidate.revision, candidate.head)
		if err != nil || chain == nil || len(chain) != 0 {
			t.Fatalf("unbound or current head must return an empty array: %v, %v", chain, err)
		}
	}
	known, err := friendTargetRosterChain(ctx, tx, fixture.scope, current, first.proof.Record.Revision, first.head)
	if err != nil || len(known) != 1 || verifiedTestRelayRoster(t, known[0]).head != first.head {
		t.Fatalf("bounded signed continuity missing: %d, %v", len(known), err)
	}
	for _, candidate := range []struct {
		revision int64
		head     string
	}{
		{first.proof.Record.Revision, strings.Repeat("f", 64)},
		{second.proof.Record.Revision, first.head},
		{second.proof.Record.Revision + 1, second.head},
	} {
		chain, err := friendTargetRosterChain(ctx, tx, fixture.scope, current, candidate.revision, candidate.head)
		if !errors.Is(err, errRelayRosterDenied) || chain != nil {
			t.Fatalf("conflict or rollback exposed a chain: %d, %v", len(chain), err)
		}
	}
}
