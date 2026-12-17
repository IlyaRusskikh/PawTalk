//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestWindowsCapacitySchemaWireCanonicalShapeAndDDL(t *testing.T) {
	if got := relayWindowsCapacitySchemaDDLDigest(); got != "c00753fff0a1ba8d04c1c882ea5ba2ac3cbba41579168ccb02bda2c0d6b6422c" {
		t.Fatalf("Server DDL differs from Host-pinned DDL: %s", got)
	}
	response := relayWindowsSchemaResponse{relayWindowsSchemaRequest: relayWindowsSchemaRequest{
		WireVersion: "1", Kind: "SCHEMA_PREPARED", RuntimeInstanceID: strings.Repeat("1", 64),
		SessionNonce: strings.Repeat("2", 64), RequestNonce: strings.Repeat("3", 64),
		OperationID: strings.Repeat("4", 64), State: "ABSENT", FRevision: "1",
		FOperation: strings.Repeat("5", 64), FDigest: strings.Repeat("6", 64),
		DDLDigest: relayWindowsCapacitySchemaDDLDigest(), PreparedDigest: relayCapacityZeroDigest,
		ObservationDigest: strings.Repeat("7", 64), MAC: strings.Repeat("8", 64),
	}, RecordDigest: strings.Repeat("9", 64)}
	raw, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil || len(fields) != 15 || fields["recordDigest"] != response.RecordDigest {
		t.Fatalf("incorrect flattened Host response: %s, %v", raw, err)
	}
}

func testWindowsCapacitySchemaReceipt(f relayHostAuthorityHead, state relayCapacitySchemaState, ddl string) relayWindowsCapacitySchemaReceipt {
	return relayWindowsCapacitySchemaReceipt{
		operationID: strings.Repeat("1", 64), preparedDigest: strings.Repeat("2", 64),
		runtimeInstanceID: strings.Repeat("3", 64), hostSessionID: strings.Repeat("6", 64),
		challengeNonce:    strings.Repeat("4", 64),
		observationDigest: strings.Repeat("5", 64), ddlDigest: ddl, f: f, state: state,
		deadline: time.Now().Add(4 * time.Second),
	}
}

func TestWindowsCapacitySchemaPermitFirstCreationAndConfirmation(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	store := fixture.runtime.store
	prepared := 0
	prepare := func(_ context.Context, f relayHostAuthorityHead, state relayCapacitySchemaState, ddl string) (relayWindowsCapacitySchemaReceipt, error) {
		prepared++
		if f != fixture.initial || state != relayCapacitySchemaAbsent {
			t.Fatalf("Host callback saw wrong snapshot: F=%+v state=%q", f, state)
		}
		return testWindowsCapacitySchemaReceipt(f, state, ddl), nil
	}
	permit, err := store.prepareRelayWindowsCapacitySchemaPermit(t.Context(), fixture.scope, prepare)
	if err != nil || prepared != 1 {
		t.Fatalf("first intent: %v, callbacks %d", err, prepared)
	}
	confirmCount := 0
	confirm := func(_ context.Context, _ *relayWindowsCapacitySchemaPermit) error { confirmCount++; return nil }
	if err := store.confirmRelayWindowsCapacitySchemaPermit(t.Context(), permit, permit.runtime, permit.hostSession, confirm); !errors.Is(err, errRelayCapacityProjection) {
		t.Fatalf("confirmed before DDL: %v", err)
	}
	// An invalid confirmation must not consume the one permitted confirmation.
	if err := store.consumeRelayWindowsCapacitySchemaPermit(t.Context(), permit); err != nil {
		t.Fatalf("first DDL: %v", err)
	}
	if err := store.consumeRelayWindowsCapacitySchemaPermit(t.Context(), permit); !errors.Is(err, errRelayCapacityProjection) {
		t.Fatalf("reused DDL permit: %v", err)
	}
	if err := store.confirmRelayWindowsCapacitySchemaPermit(t.Context(), permit, permit.runtime, permit.hostSession, confirm); err != nil {
		t.Fatalf("first confirmation: %v", err)
	}
	if err := store.confirmRelayWindowsCapacitySchemaPermit(t.Context(), permit, permit.runtime, permit.hostSession, confirm); !errors.Is(err, errRelayCapacityProjection) || confirmCount != 1 {
		t.Fatalf("replayed confirmation: %v, callbacks %d", err, confirmCount)
	}
	f, state, err := store.readRelayCapacitySchemaStateWithFullF(t.Context(), fixture.scope)
	if err != nil || f != fixture.initial || state != relayCapacitySchemaEmpty {
		t.Fatalf("created wrong schema: F=%+v state=%q error=%v", f, state, err)
	}
	if _, err := store.prepareRelayWindowsCapacitySchemaPermit(t.Context(), fixture.scope, prepare); !errors.Is(err, errRelayCapacityProjection) || prepared != 1 {
		t.Fatalf("accepted second first intent: %v, callbacks %d", err, prepared)
	}
}

func TestWindowsCapacitySchemaPermitRejectsForeignAndStaleState(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	store := fixture.runtime.store
	prepare := func(_ context.Context, f relayHostAuthorityHead, state relayCapacitySchemaState, ddl string) (relayWindowsCapacitySchemaReceipt, error) {
		return testWindowsCapacitySchemaReceipt(f, state, ddl), nil
	}
	foreignScope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("e", 64), GenerationID: fixture.scope.GenerationID}
	if _, err := store.prepareRelayWindowsCapacitySchemaPermit(t.Context(), foreignScope, prepare); !errors.Is(err, errRelayCapacityProjection) {
		t.Fatalf("foreign scope: %v", err)
	}
	permit, err := store.prepareRelayWindowsCapacitySchemaPermit(t.Context(), fixture.scope, prepare)
	if err != nil {
		t.Fatal(err)
	}
	foreignStore := &membershipStore{db: store.db, now: store.now}
	if err := foreignStore.consumeRelayWindowsCapacitySchemaPermit(t.Context(), permit); !errors.Is(err, errRelayCapacityProjection) {
		t.Fatalf("foreign store: %v", err)
	}
	// The same permit is spent after any attempted consume, so a failed or
	// ambiguous write cannot trigger an unqualified retry.
	if err := store.consumeRelayWindowsCapacitySchemaPermit(t.Context(), permit); !errors.Is(err, errRelayCapacityProjection) {
		t.Fatalf("replayed spent permit: %v", err)
	}
	permit, err = store.prepareRelayWindowsCapacitySchemaPermit(t.Context(), fixture.scope, prepare)
	if err != nil {
		t.Fatal(err)
	}
	permit.deadline = time.Now().Add(-time.Second)
	if err := store.consumeRelayWindowsCapacitySchemaPermit(t.Context(), permit); !errors.Is(err, errRelayCapacityProjection) {
		t.Fatalf("expired permit: %v", err)
	}
	if _, state, err := store.readRelayCapacitySchemaStateWithFullF(t.Context(), fixture.scope); err != nil || state != relayCapacitySchemaAbsent {
		t.Fatalf("rejected attempts changed schema: %q, %v", state, err)
	}
}

func TestWindowsCapacitySchemaReceiptMustMatchObservedState(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	store := fixture.runtime.store
	prepare := func(_ context.Context, f relayHostAuthorityHead, state relayCapacitySchemaState, ddl string) (relayWindowsCapacitySchemaReceipt, error) {
		receipt := testWindowsCapacitySchemaReceipt(f, state, ddl)
		receipt.f.Digest = strings.Repeat("f", 64)
		return receipt, nil
	}
	if _, err := store.prepareRelayWindowsCapacitySchemaPermit(t.Context(), fixture.scope, prepare); !errors.Is(err, errRelayCapacityProjection) {
		t.Fatalf("accepted mismatched receipt: %v", err)
	}
}
