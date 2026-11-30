package main

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayRuntimeStatusSamplesOnlyVerifiedAggregateCounters(t *testing.T) {
	ctx := t.Context()
	publisher, _, host, fixture := newDirectConsentPublisherFixture(t)
	gate := publisher.gate
	if _, err := gate.change(ctx, strings.Repeat("b", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.IssueGrant(ctx, tx, fixture.now, testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4}),
			relaypolicy.GrantRequest{ID: "runtime-status-test", ProfileID: strings.Repeat("9", 64),
				Source: relaypolicy.OperatorGrant, ExpiresAt: fixture.now.Add(time.Minute)})
	}); err != nil {
		t.Fatal(err)
	}
	mailbox := relayDeviceMailbox{gate: gate}
	broker := &embeddedRelayBroker{} // No stream is available and no queue usage may be inferred.
	revision := host.confirmed
	transitions := host.transitions
	sampled := false
	consume := func(_ context.Context, observation verifiedRelayHostObservation, snapshot relayRuntimeStatus) error {
		t.Helper()
		if observation.head != revision || snapshot.Version != 1 || !validHexID(snapshot.ServerID, 32) ||
			snapshot.ObservedAtMS != fixture.now.UnixMilli() || snapshot.AppliedMode != nil ||
			snapshot.Health != "unknown" || snapshot.Pressure != "unknown" || len(snapshot.Metrics) != 3 {
			t.Fatalf("unexpected scope or unsupported measurements: %+v", snapshot)
		}
		for _, name := range []string{"profiles", "externalProfiles", "grantRecords"} {
			metric, present := snapshot.Metrics[name]
			if !present || metric.Value < 1 || metric.Limit != nil {
				t.Fatalf("invalid aggregate %q: %+v", name, metric)
			}
		}
		sampled = true
		return nil
	}
	if err := collectRelayRuntimeStatus(ctx, mailbox, broker, consume); err != nil || !sampled || host.transitions != transitions {
		t.Fatalf("read-only sample changed authority or failed: %v", err)
	}
	// This snapshot is already occupied. A smaller enrollment policy must
	// be visible without reclassifying or revoking any existing profiles.
	capacity := relaypolicy.Capacity{TotalProfiles: 1, ReservedMembers: 1}
	mailbox.admissionCapacity = &capacity
	if _, err := gate.change(ctx, strings.Repeat("d", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.IssueGrant(ctx, tx, fixture.now, testRelayAdmissionPolicy(capacity),
			relaypolicy.GrantRequest{ID: "runtime-status-over-limit", ProfileID: strings.Repeat("8", 64),
				Source: relaypolicy.OperatorGrant, ExpiresAt: fixture.now.Add(time.Minute)})
	}); !errors.Is(err, relaypolicy.ErrProfileLimit) {
		t.Fatalf("new grant at the lowered cap = %v", err)
	}
	limited := func(_ context.Context, observation verifiedRelayHostObservation, snapshot relayRuntimeStatus) error {
		profiles, external := snapshot.Metrics["profiles"], snapshot.Metrics["externalProfiles"]
		if observation.head != revision || snapshot.Pressure != "over-limit" || profiles.Limit == nil || *profiles.Limit != 1 ||
			external.Limit == nil || *external.Limit != 0 || profiles.Value < 1 || external.Value < 1 ||
			snapshot.Metrics["grantRecords"].Limit != nil {
			t.Fatalf("did not report the exact lowered admission capacity: %+v", snapshot)
		}
		return nil
	}
	if err := collectRelayRuntimeStatus(ctx, mailbox, broker, limited); err != nil || host.transitions != transitions {
		t.Fatalf("over-limit sample changed authority or failed: %v", err)
	}
	mailbox.admissionCapacity = nil
	sampled = false
	host.confirmed.Digest = strings.Repeat("7", 64)
	if err := collectRelayRuntimeStatus(ctx, mailbox, broker, consume); !errors.Is(err, errRelayHostObservationDenied) || sampled {
		t.Fatalf("mismatched Host head supplied an observation: %v", err)
	}
	host.confirmed = revision
	fence := gate.runtime.store.relayEffectFence()
	fence.Lock()
	err := collectRelayRuntimeStatus(ctx, mailbox, broker, consume)
	fence.Unlock()
	if !errors.Is(err, errRelayHostObservationDenied) || sampled {
		t.Fatalf("read competed with an existing Relay effect: %v", err)
	}
}
