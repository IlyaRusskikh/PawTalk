package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestQualifiedCapacityOwnerRequiresIndependentHostBindingAndPinnedBroker(t *testing.T) {
	fixture := newRelaySessionTestFixture(t)
	binding := relayHostBinding{Project: "pawtalk-aaaaaaaaaaaa", RelayID: fixture.scope.RelayID,
		Generation: fixture.scope.GenerationID, RuntimeID: strings.Repeat("3", 32)}
	budget := &relaypolicy.DeviceMailboxBrokerBudget{MaxRecords: 8, MaxBytes: 4096,
		PayloadOverheadBytes: relayBrokerMinPayloadCharge, MarkerBytes: relayBrokerMinMarkerCharge}
	base := standaloneRelayPolicy{
		embeddedBroker: true, sessions: fixture.limits, maxTTL: 2 * time.Hour,
		queue: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 512,
			MaxReservations: 4, DeviceBrokerBudget: budget},
		openEmbeddedPayload: func(relaypolicy.FriendCodeScope) (standaloneRelayEmbeddedPayload, error) {
			return standaloneRelayEmbeddedPayload{}, errRelayCapacityApplication
		},
	}
	secret := [32]byte{1}
	host := relayDenyPolicyTestHost{}
	if _, err := newRelayCapacityQualifiedOwnerFactory(fixture.store, binding, "", secret, nil, base); err == nil {
		t.Fatal("missing independent Host transport accepted")
	}
	if _, err := newRelayCapacityQualifiedOwnerFactory(fixture.store, binding, "", [32]byte{}, host, base); err == nil {
		t.Fatal("missing Host observation secret accepted")
	}
	if _, err := newRelayCapacityQualifiedOwnerFactory(fixture.store, binding,
		strings.Repeat("a", 64), secret, host, base); err == nil {
		t.Fatal("legacy genesis accepted by capacity-managed owner")
	}
	base.queue.DeviceBrokerBudget.StreamID = strings.Repeat("f", 64)
	if _, err := newRelayCapacityQualifiedOwnerFactory(fixture.store, binding, "", secret, host, base); err == nil {
		t.Fatal("foreign physical stream accepted by capacity-managed owner")
	}
	base.queue.DeviceBrokerBudget.StreamID = ""
	if err := relayCapacityPinnedBrokerRequired(standaloneRelayPolicy{qualifiedCapacity: &relayCapacitySnapshot{}}, false); err == nil {
		t.Fatal("unpinned physical broker budget accepted")
	}
	if err := relayCapacityPinnedBrokerRequired(standaloneRelayPolicy{qualifiedCapacity: &relayCapacitySnapshot{}}, true); err != nil {
		t.Fatalf("pinned broker budget rejected: %v", err)
	}
	factory, err := newRelayCapacityQualifiedOwnerFactory(fixture.store, binding, "", secret, host, base)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := relayCapacitySnapshotFromPolicy(capacityApplicationPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := factory(snapshot); err == nil {
		t.Fatal("foreign Relay identity accepted")
	}
	snapshot.relayID, snapshot.generation = binding.RelayID, binding.Generation
	owner, err := factory(snapshot)
	if err != nil || owner == nil {
		t.Fatalf("exact qualified owner rejected: %v", err)
	}
	if _, _, err := owner(context.Background(), &membershipStore{db: fixture.store.db}, t.TempDir()); !errors.Is(err, errRelayCapacityApplication) {
		t.Fatalf("foreign Server writer accepted: %v", err)
	}
	base.queue.DeviceBrokerBudget.MaxBytes = 1
	base.friendRequest = &relayFriendRequestPolicy{limits: relaypolicy.FriendRequestQueueLimits{
		DeviceBrokerBudget: &relaypolicy.DeviceMailboxBrokerBudget{MaxRecords: 3, MaxBytes: 96},
	}}
	copy := copyRelayCapacityOwnerPolicy(base)
	base.queue.DeviceBrokerBudget.MaxBytes = 2
	base.friendRequest.limits.DeviceBrokerBudget.MaxBytes = 192
	if copy.queue.DeviceBrokerBudget.MaxBytes != 1 {
		t.Fatal("physical broker budget still aliases caller policy")
	}
	if copy.friendRequest.limits.DeviceBrokerBudget.MaxBytes != 96 {
		t.Fatal("friend request broker budget still aliases caller policy")
	}
}
