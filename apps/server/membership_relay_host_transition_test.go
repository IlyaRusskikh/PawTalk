package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRelayAuthorityGateRejectsUnauthenticatedPrepareAndCloses(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 16}
	genesis := testRelayAuthorityGenesis(t, fixture, authority)
	_, _, secret, _ := relayHostObservationFixture()
	runtime := fixture.runtime(t, nil)
	var transitions []string
	gate := relayAuthorityGate{
		authority: authority, runtime: runtime, project: "pawtalk-012345abcdef",
		secret: secret, clock: func() time.Time { return fixture.now },
		observe: func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			return validRelayHostTestResponse(t, secret, request), nil
		},
		transition: func(_ context.Context, request relayHostTransitionRequest) (relayHostObservationResponse, error) {
			transitions = append(transitions, request.Action)
			wrong := request
			wrong.Action = relayHostFinalize
			proof, err := wrong.mac(secret, relayHostTransitionResponseDomain)
			return relayHostObservationResponse{MAC: hex.EncodeToString(proof)}, err
		},
	}
	_, err := gate.change(t.Context(), strings.Repeat("b", 64), relayAuthorityTestGrantMutation(fixture, "uncommitted"))
	if !errors.Is(err, errRelayHostObservationDenied) || len(transitions) != 1 || transitions[0] != relayHostPrepare {
		t.Fatalf("untrusted prepare: transitions %v, error %v", transitions, err)
	}
	expectRelayAuthorityCurrent(t, fixture, authority, genesis, nil)
	expectRelayAuthorityGrantCount(t, fixture, 0)
	if err := gate.withCurrent(t.Context(), func(context.Context, *sql.Tx) error {
		t.Fatal("uncertain gate executed protected work")
		return nil
	}); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("expected closed gate, got %v", err)
	}
}

func TestRelayAuthorityGateRollsBackDatabaseFailureAfterPrepare(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 16}
	genesis := testRelayAuthorityGenesis(t, fixture, authority)
	_, _, secret, _ := relayHostObservationFixture()
	gate := relayAuthorityGate{
		authority: authority, runtime: fixture.runtime(t, nil), project: "pawtalk-012345abcdef",
		secret: secret, clock: func() time.Time { return fixture.now },
		observe: func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			return validRelayHostTestResponse(t, secret, request), nil
		},
		transition: func(_ context.Context, request relayHostTransitionRequest) (relayHostObservationResponse, error) {
			if request.Action != relayHostPrepare {
				t.Fatal("database failure must prevent FINALIZE")
			}
			proof, err := request.mac(secret, relayHostTransitionResponseDomain)
			return relayHostObservationResponse{MAC: hex.EncodeToString(proof)}, err
		},
	}
	if err := gate.withCurrent(t.Context(), relayAuthorityTestGrantMutation(fixture, "outside-transition")); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("normal gate allowed authority mutation: %v", err)
	}
	expectRelayAuthorityGrantCount(t, fixture, 0)
	calls := 0
	mutate := relayAuthorityTestGrantMutation(fixture, "rolled-back")
	_, err := gate.change(t.Context(), strings.Repeat("b", 64), func(ctx context.Context, tx *sql.Tx) error {
		if err := mutate(ctx, tx); err != nil {
			return err
		}
		calls++
		if calls == 2 {
			_, err := tx.ExecContext(ctx, "SELECT * FROM test_table_that_does_not_exist")
			return err
		}
		return nil
	})
	if calls != 2 || err == nil {
		t.Fatalf("expected SQLite failure on the commit path: calls %d, error %v", calls, err)
	}
	expectRelayAuthorityCurrent(t, fixture, authority, genesis, nil)
	expectRelayAuthorityGrantCount(t, fixture, 0)
	if err := gate.withCurrent(t.Context(), func(context.Context, *sql.Tx) error {
		t.Fatal("uncertain gate executed protected work")
		return nil
	}); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("expected closed gate, got %v", err)
	}
}
