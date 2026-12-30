package main

import (
	"context"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/nats-io/nats.go/jetstream"
	"pawtalk/server/internal/relaypolicy"
)

type relayNativeCombinedFirstContactBroker struct {
	*embeddedRelayBroker
}

func TestNativeCombinedFirstContactFixtureUsesResolvedStream(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	limits := relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128,
		MaxReservedBytes: 512, MaxReservations: 4, MaxRetainedReservations: 8}
	mailbox := relayDeviceMailbox{gate: fixture.gate, limits: limits,
		friendRequests: &relayFriendRequestPolicy{limits: limits}}
	prepareNativeCombinedFirstContactBroker(t, t.Context(), &mailbox)
	want, err := relaypolicy.DeviceMailboxBrokerStreamID(fixture.scope)
	if err != nil || mailbox.limits.DeviceBrokerBudget == nil ||
		mailbox.limits.DeviceBrokerBudget.StreamID != want {
		t.Fatalf("fixture mailbox did not receive the broker stream: %v", err)
	}
}

func prepareNativeCombinedFirstContactBroker(t *testing.T, ctx context.Context, mailbox *relayDeviceMailbox) relaySignalQualificationBroker {
	t.Helper()
	limits := mailbox.limits
	physicalRecords := max(limits.MaxReservations, limits.MaxRetainedReservations)
	limits.DeviceBrokerBudget = &relaypolicy.DeviceMailboxBrokerBudget{
		MaxRecords:           physicalRecords,
		MaxBytes:             limits.MaxReservedBytes + physicalRecords*relayBrokerMinPayloadCharge,
		PayloadOverheadBytes: relayBrokerMinPayloadCharge,
		MarkerBytes:          relayBrokerMinMarkerCharge,
	}
	policy := standaloneRelayPolicy{
		queue: limits, friendRequest: mailbox.friendRequests,
		openEmbeddedPayload: func(scope relaypolicy.FriendCodeScope) (standaloneRelayEmbeddedPayload, error) {
			if scope != mailbox.gate.authority.scope {
				return standaloneRelayEmbeddedPayload{}, errRelayHostObservationDenied
			}
			return standaloneRelayEmbeddedPayload{brokerDir: t.TempDir(), close: func() {}}, nil
		},
	}
	resolved, _, err := relayBrokerBudgetPlan(mailbox.gate.authority.scope, policy)
	if err != nil {
		t.Fatal(err)
	}
	limits.DeviceBrokerBudget = &resolved
	broker, payload, err := prepareStandaloneEmbeddedBroker(ctx, mailbox.gate, policy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		broker.Close()
		payload.close()
	})
	if !embeddedRelayBrokerLocal(broker.server) {
		t.Fatal("native fixture exposed a broker listener")
	}
	real := &relayNativeCombinedFirstContactBroker{broker}
	mailbox.broker, mailbox.limits = real, limits
	return real
}

func (fixture *relayNativeCombinedFirstContactBroker) verifiedPackets(ctx context.Context) (map[string]string, error) {
	fixture.mu.RLock()
	defer fixture.mu.RUnlock()
	info, err := fixture.stream.Info(ctx)
	if err != nil {
		return nil, err
	}
	packets := make(map[string]string)
	for seq := info.State.FirstSeq; seq > 0 && seq <= info.State.LastSeq; seq++ {
		raw, err := fixture.stream.GetMsg(ctx, seq)
		if errors.Is(err, jetstream.ErrMsgNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		record, terminal, err := fixture.metadata(raw)
		if err != nil || raw.Sequence != seq || terminal || packets[raw.Subject] != "" {
			return nil, errors.Join(errEmbeddedRelayBroker, err)
		}
		packets[raw.Subject] = hex.EncodeToString(record.CiphertextDigest[:])
	}
	if uint64(len(packets)) != info.State.Msgs {
		return nil, errEmbeddedRelayBroker
	}
	return packets, nil
}
