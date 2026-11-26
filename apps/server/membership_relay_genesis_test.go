package main

import (
	"context"
	"crypto/hmac"
	"errors"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func validRelayGenesisTestResponse(t *testing.T, secret [32]byte, request relayHostObservationRequest) relayHostObservationResponse {
	t.Helper()
	expected := relayHostTestMAC(t, secret, "pawtalk-relay-host-genesis-request-v1", request)
	if !hmac.Equal([]byte(expected), []byte(request.MAC)) {
		t.Fatal("request did not use the genesis MAC domain")
	}
	return relayHostObservationResponse{MAC: relayHostTestMAC(t, secret, "pawtalk-relay-host-genesis-response-v1", request)}
}

func relayGenesisTableCount(t *testing.T, fixture *relaySessionTestFixture) int {
	t.Helper()
	var count int
	if err := fixture.store.db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM sqlite_schema
		WHERE type='table' AND name GLOB 'relay_*' AND name != 'relay_session_test_authority'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestRelayGenesisPlanBindsPristineSchemaAndOperation(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 16}
	op := strings.Repeat("a", 64)
	want := relayHostAuthorityHead{Revision: 1, Operation: op, Digest: testRelayAuthorityDigest(t, fixture, authority, nil)}
	for range 2 {
		if head, err := planRelayGenesis(t.Context(), fixture.scope, op); err != nil || head != want {
			t.Fatalf("pristine plan = (%+v, %v), want %+v", head, err, want)
		}
	}
	other := fixture.scope
	other.GenerationID = strings.Repeat("4", 64)
	if head, err := planRelayGenesis(t.Context(), other, op); err != nil || head.Digest == want.Digest {
		t.Fatalf("plan did not bind the generation: %v", err)
	}
	for _, invalid := range []struct {
		scope relaypolicy.FriendCodeScope
		op    string
	}{{fixture.scope, ""}, {fixture.scope, "malformed"}, {relaypolicy.FriendCodeScope{}, op}} {
		if head, err := planRelayGenesis(t.Context(), invalid.scope, invalid.op); err == nil || head != (relayHostAuthorityHead{}) {
			t.Fatalf("invalid genesis plan returned a checkpoint: %v", err)
		}
	}
}

func TestRelayGenesisRequiresProofBeforeInstallingAndRetainsExistingHead(t *testing.T) {
	fixture := newRelaySessionTestFixture(t)
	binding := testRelayStartupBinding(fixture)
	_, _, secret, _ := relayHostObservationFixture()
	clock := func() time.Time { return fixture.now }
	ctx := t.Context()
	op := strings.Repeat("a", 64)
	genesis, err := planRelayGenesis(ctx, fixture.scope, op)
	if err != nil {
		t.Fatal(err)
	}
	noExchange := func(context.Context, relayHostObservationRequest) (relayHostObservationResponse, error) {
		t.Error("legacy read-only startup asked to provision missing authority")
		return relayHostObservationResponse{}, nil
	}
	if err := verifyOrInitializeRelayStartup(ctx, fixture.store, binding, "", secret, clock, noExchange, noExchange); err == nil {
		t.Fatal("missing legacy checkpoint was accepted")
	}
	transportError := errors.New("fixture Manager unavailable")
	for _, exchange := range []exchangeRelayHostObservation{
		func(context.Context, relayHostObservationRequest) (relayHostObservationResponse, error) {
			return relayHostObservationResponse{}, transportError
		},
		func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			return relayHostObservationResponse{MAC: request.MAC}, nil
		},
		func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			// A real revision-one observation is not a one-time genesis permit.
			return relayHostObservationResponse{MAC: relayHostTestMAC(t, secret, "pawtalk-relay-host-observation-response-v1", request)}, nil
		},
	} {
		if err := verifyOrInitializeRelayStartup(ctx, fixture.store, binding, op, secret, clock, noExchange, exchange); err == nil {
			t.Fatal("startup initialized without a Manager proof")
		}
		if count := relayGenesisTableCount(t, fixture); count != 0 {
			t.Fatalf("failed Manager exchange initialized %d Relay tables", count)
		}
	}
	observe := func(want relayHostAuthorityHead) exchangeRelayHostObservation {
		return func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			if request.Head != want || request.relayHostBinding != binding {
				t.Fatalf("startup asked for a different checkpoint: %+v", request.Head)
			}
			return validRelayHostTestResponse(t, secret, request), nil
		}
	}
	permitAvailable := true
	permit := func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
		if !permitAvailable {
			return relayHostObservationResponse{}, errRelayHostObservationDenied
		}
		if request.Head != genesis || request.relayHostBinding != binding {
			t.Fatal("genesis permit did not bind the exact checkpoint")
		}
		permitAvailable = false
		return validRelayGenesisTestResponse(t, secret, request), nil
	}
	if err := verifyOrInitializeRelayStartup(ctx, fixture.store, binding, op, secret, clock, noExchange, permit); err != nil {
		t.Fatalf("install exact authenticated genesis: %v", err)
	}
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 16}
	expectRelayAuthorityCurrent(t, fixture, authority, genesis, nil)
	if err := verifyOrInitializeRelayStartup(ctx, fixture.store, binding, op, secret, clock, observe(genesis), noExchange); err != nil {
		t.Fatalf("retry of authenticated genesis: %v", err)
	}
	restored := newRelaySessionTestFixture(t)
	if err := verifyOrInitializeRelayStartup(ctx, restored.store, binding, op, secret, clock, observe(genesis), permit); err == nil {
		t.Fatal("restoring pristine Server data reused an already consumed genesis permit")
	}
	if count := relayGenesisTableCount(t, restored); count != 0 {
		t.Fatalf("consumed permit initialized %d tables in restored Server data", count)
	}
	mutation := relayAuthorityTestGrantMutation(fixture, "post-genesis-grant")
	next, err := authority.plan(ctx, genesis, strings.Repeat("b", 64), mutation)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.commitPrepared(ctx, genesis, next, mutation); err != nil {
		t.Fatal(err)
	}
	for _, operation := range []string{"", op} {
		if err := verifyOrInitializeRelayStartup(ctx, fixture.store, binding, operation, secret, clock, observe(next), noExchange); err != nil {
			t.Fatalf("startup did not verify the existing successor read-only: %v", err)
		}
	}
	expectRelayAuthorityCurrent(t, fixture, authority, next, nil)
	expectRelayAuthorityGrantCount(t, fixture, 1)
}

func TestRelayGenesisRejectsExistingAuthorityInAnotherScope(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	other := *fixture
	other.scope.GenerationID = strings.Repeat("4", 64)
	proof := signTestRelayRoster(t, newTestMemberSigner(20).root, fixture.key, verifiedRelayRoster{}, fixture.now)
	roster := verifiedTestRelayRoster(t, proof)
	observeTestRelayRoster(t, &other, roster.profileID, proof, relayRosterAccepted, nil)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 16}
	op := strings.Repeat("a", 64)
	head, err := planRelayGenesis(t.Context(), fixture.scope, op)
	if err != nil || head.Digest != testRelayAuthorityDigest(t, fixture, authority, nil) {
		t.Fatalf("fixture did not preserve empty digest in the target scope: %v", err)
	}
	_, _, secret, _ := relayHostObservationFixture()
	binding := testRelayStartupBinding(fixture)
	if err := verifyOrInitializeRelayStartup(t.Context(), fixture.store, binding, op, secret, func() time.Time { return fixture.now }, nil,
		func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			return validRelayGenesisTestResponse(t, secret, request), nil
		}); err == nil {
		t.Fatal("startup replaced authority still present under another generation")
	}
	expectRelayAuthorityCurrent(t, fixture, authority, relayHostAuthorityHead{}, errRelayServerAuthorityMismatch)
	known, err := loadRelayRoster(t.Context(), fixture.store.db, other.scope, roster.profileID)
	if err != nil || known.head != roster.head {
		t.Fatalf("old generation roster was changed by rejected initialization: %v", err)
	}
}

func TestRelayGenesisRejectsStateCommittedDuringManagerExchange(t *testing.T) {
	fixture := newRelaySessionTestFixture(t)
	other := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 16}
	other.scope.GenerationID = strings.Repeat("4", 64)
	op := strings.Repeat("a", 64)
	otherHead, err := planRelayGenesis(t.Context(), other.scope, strings.Repeat("b", 64))
	if err != nil {
		t.Fatal(err)
	}
	_, _, secret, _ := relayHostObservationFixture()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	changed := false
	err = verifyOrInitializeRelayStartup(ctx, fixture.store, testRelayStartupBinding(fixture), op, secret,
		func() time.Time { return fixture.now }, nil, func(ctx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			tx, err := fixture.store.db.BeginTx(ctx, nil)
			if err != nil {
				return relayHostObservationResponse{}, err
			}
			defer tx.Rollback()
			if err := relaypolicy.EnsureSchema(ctx, tx); err != nil {
				return relayHostObservationResponse{}, err
			}
			if err := other.installGenesis(ctx, tx, otherHead); err != nil {
				return relayHostObservationResponse{}, err
			}
			if err := tx.Commit(); err != nil {
				return relayHostObservationResponse{}, err
			}
			changed = true
			return validRelayGenesisTestResponse(t, secret, request), nil
		})
	if err == nil || !changed {
		t.Fatalf("startup did not reject a different genesis committed while exchanging proof: %v", err)
	}
	expectRelayAuthorityCurrent(t, fixture, other, otherHead, nil)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 16}
	expectRelayAuthorityCurrent(t, fixture, authority, relayHostAuthorityHead{}, errRelayServerAuthorityMismatch)
}

func TestRelayGenesisRollsBackSchemaIfCheckpointInsertFails(t *testing.T) {
	fixture := newRelaySessionTestFixture(t)
	ctx := t.Context()
	if _, err := fixture.store.db.ExecContext(ctx, `CREATE TABLE relay_server_authority (
		id INTEGER PRIMARY KEY, relay_id TEXT, generation_id TEXT, revision INTEGER, operation TEXT, digest TEXT) STRICT`); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.store.db.ExecContext(ctx, `CREATE TRIGGER reject_genesis AFTER INSERT ON relay_server_authority
		BEGIN SELECT RAISE(ABORT, 'fixture rejects genesis'); END`); err != nil {
		t.Fatal(err)
	}
	_, _, secret, _ := relayHostObservationFixture()
	op := strings.Repeat("a", 64)
	err := verifyOrInitializeRelayStartup(ctx, fixture.store, testRelayStartupBinding(fixture), op, secret,
		func() time.Time { return fixture.now }, nil, func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			return validRelayGenesisTestResponse(t, secret, request), nil
		})
	if err == nil || !strings.Contains(err.Error(), "fixture rejects genesis") {
		t.Fatalf("SQLite did not reach the failing checkpoint write: %v", err)
	}
	if tables := relayGenesisTableCount(t, fixture); tables != 1 {
		t.Fatalf("failed genesis leaked %d new Relay tables", tables-1)
	}
	var rows int
	if err := fixture.store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM relay_server_authority").Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("failed genesis left %d checkpoint rows: %v", rows, err)
	}
}
