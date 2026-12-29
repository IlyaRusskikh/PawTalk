package main

import (
	"errors"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestOpaqueFriendCapacityRequiresExactHostGenerationAndBoundedBudget(t *testing.T) {
	scope := relaypolicy.FriendCodeScope{RelayID: "relay", GenerationID: "generation"}
	limits := relaypolicy.OpaqueFriendLimits{MaxCapabilities: 2, MaxRetainedEvents: 4,
		MaxEventsPerCapability: 2, MaxEnvelopeBytes: 128, MaxReservedBytes: 512,
		MaxLifetime: time.Hour}
	capacity := relayCapacitySnapshot{relayID: scope.RelayID, generation: scope.GenerationID,
		maxQueuedBytes: 1024, messageTTL: 2 * time.Hour}
	mailbox := relayDeviceMailbox{gate: &relayAuthorityGate{authority: relayAuthorityDatabase{
		scope: scope, protocol: 4}}, opaqueFriendLimits: &limits, qualifiedCapacity: &capacity}
	if !mailbox.qualifiedOpaqueFriendCapacity() {
		t.Fatal("exact Host capacity rejected")
	}
	for name, mutate := range map[string]func(*relayDeviceMailbox){
		"missing limits":        func(m *relayDeviceMailbox) { m.opaqueFriendLimits = nil },
		"missing Host capacity": func(m *relayDeviceMailbox) { m.qualifiedCapacity = nil },
		"old Host protocol":     func(m *relayDeviceMailbox) { m.gate.authority.protocol = 3 },
		"other generation": func(m *relayDeviceMailbox) {
			copy := *m.qualifiedCapacity
			copy.generation = "other"
			m.qualifiedCapacity = &copy
		},
		"over Host queue": func(m *relayDeviceMailbox) {
			copy := *m.opaqueFriendLimits
			copy.MaxReservedBytes = 2048
			m.opaqueFriendLimits = &copy
		},
		"over Host lifetime": func(m *relayDeviceMailbox) {
			copy := *m.opaqueFriendLimits
			copy.MaxLifetime = 3 * time.Hour
			m.opaqueFriendLimits = &copy
		},
	} {
		t.Run(name, func(t *testing.T) {
			copy := mailbox
			gate := *mailbox.gate
			copy.gate = &gate
			mutate(&copy)
			if copy.qualifiedOpaqueFriendCapacity() {
				t.Fatal("unqualified opaque route admitted")
			}
		})
	}
}

func TestOpaqueFriendReservationRejectsSharedHostQueueOverflow(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	tx := fixture.tx(t)
	defer tx.Rollback()
	if err := relaypolicy.InstallOpaqueFriendPrototypeSchema(t.Context(), tx); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(t.Context(), `UPDATE main.relay_policy_schema SET version=2 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	limits := relaypolicy.OpaqueFriendLimits{MaxCapabilities: 1, MaxRetainedEvents: 1,
		MaxEventsPerCapability: 1, MaxEnvelopeBytes: 16, MaxReservedBytes: 32,
		MaxLifetime: time.Minute}
	capacity := relayCapacitySnapshot{relayID: fixture.scope.RelayID,
		generation: fixture.scope.GenerationID, maxQueuedBytes: 32, messageTTL: time.Hour}
	mailbox := relayDeviceMailbox{gate: &relayAuthorityGate{authority: relayAuthorityDatabase{
		scope: fixture.scope, protocol: 4}}, opaqueFriendLimits: &limits, qualifiedCapacity: &capacity}
	if err := mailbox.checkOpaqueFriendQueuedReservation(t.Context(), tx, fixture.scope); err != nil {
		t.Fatalf("empty queue: %v", err)
	}
	if _, err := tx.ExecContext(t.Context(), `INSERT INTO main.relay_friend_opaque_capabilities
		(relay_id,generation_id,secret_digest,request_id,sender_id,sender_device_id,sender_grant_id,
		recipient_id,recipient_device_id,recipient_grant_id,issued_at_ms,expires_at_ms)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID,
		make([]byte, 32), "request", "sender", "sender-device", "sender-grant",
		"recipient", "recipient-device", "recipient-grant", int64(1000), int64(2000)); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(t.Context(), `INSERT INTO main.relay_friend_opaque_events
		(relay_id,generation_id,event_id,secret_digest,sender_id,sender_device_id,
		recipient_id,recipient_device_id,ciphertext_digest,ciphertext_bytes,expires_at_ms)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID,
		"event", make([]byte, 32), "sender", "sender-device", "recipient", "recipient-device",
		make([]byte, 32), 33, int64(1800)); err != nil {
		t.Fatal(err)
	}
	if err := mailbox.checkOpaqueFriendQueuedReservation(t.Context(), tx, fixture.scope); !errors.Is(err, relaypolicy.ErrOpaqueFriendCapacity) {
		t.Fatalf("over Host queue admitted: %v", err)
	}
}
