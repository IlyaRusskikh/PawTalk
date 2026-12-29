package main

import (
	"errors"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestPreacceptCheckpointRequiresQualifiedPayloadPolicy(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	check := func(policy *relaypolicy.OpaqueFriendLimits) (bool, error) {
		t.Helper()
		tx := fixture.tx(t)
		defer tx.Rollback()
		return qualifiedOpaqueSnapshotPolicy(t.Context(), tx, policy)
	}
	if opaque, err := check(nil); err != nil || opaque {
		t.Fatalf("v3 snapshot gained pre-accept payload: %v, %v", opaque, err)
	}
	tx := fixture.tx(t)
	if err := relaypolicy.InstallOpaqueFriendPrototypeSchema(t.Context(), tx); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(t.Context(), `UPDATE main.relay_policy_schema SET version=2 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := check(nil); !errors.Is(err, errRelayAggregateCheckpointInvalid) {
		t.Fatalf("v4 snapshot accepted without a payload verifier: %v", err)
	}
	limits := &relaypolicy.OpaqueFriendLimits{MaxCapabilities: 8, MaxRetainedEvents: 16,
		MaxEventsPerCapability: 4, MaxEnvelopeBytes: 4096, MaxReservedBytes: 65536, MaxLifetime: time.Hour}
	if opaque, err := check(limits); err != nil || !opaque {
		t.Fatalf("qualified v4 payload verifier not selected: %v, %v", opaque, err)
	}
}
