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

func prepareNativeCombinedFirstContactBroker(t *testing.T, ctx context.Context, mailbox *relayDeviceMailbox) relaySignalQualificationBroker {
	t.Helper()
	limits := mailbox.limits
	limits.DeviceBrokerBudget = &relaypolicy.DeviceMailboxBrokerBudget{
		MaxRecords:           limits.MaxReservations,
		MaxBytes:             limits.MaxReservedBytes + limits.MaxReservations*relayBrokerMinPayloadCharge,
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
