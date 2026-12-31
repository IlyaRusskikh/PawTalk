package main

import (
	"context"
	"math"

	"github.com/nats-io/nats.go/jetstream"
	"pawtalk/server/internal/relaypolicy"
)

// The pinned live Server owns the only generation lease. This samples both
// actual stream configurations without opening a second NATS instance.
func (broker *embeddedRelayBroker) observeRelayV2PhysicalConfig(ctx context.Context,
	scope relaypolicy.FriendCodeScope, approved relaypolicy.DeviceMailboxBudgetSplitApproval,
	maxEnvelopeBytes int64, first relaypolicy.FirstContactBrokerBudget) (string, error) {
	digest, err := relaypolicy.DeviceMailboxBudgetSplitDigest(scope, approved)
	if err != nil || digest != approved.DecisionDigest || approved.NextV1 != approved.PreviousV1 {
		return "", errEmbeddedRelayBroker
	}
	firstRecords, firstBytes, err := first.Capacity(approved.PreviousV1.PayloadOverheadBytes,
		approved.PreviousV1.MarkerBytes)
	if err != nil || firstBytes != approved.FirstContactBytes ||
		firstRecords > math.MaxInt64-approved.PreviousV1.MaxRecords ||
		firstBytes > math.MaxInt64-approved.PreviousV1.MaxBytes ||
		maxEnvelopeBytes <= 0 || maxEnvelopeBytes > relayBrokerEnvelopeCeiling {
		return "", errEmbeddedRelayBroker
	}
	physicalDigest, err := relayV2PhysicalConfigDigest(digest, maxEnvelopeBytes)
	if err != nil {
		return "", err
	}
	broker.mu.RLock()
	defer broker.mu.RUnlock()
	if broker.server == nil || broker.connection == nil || !broker.connection.IsConnected() ||
		!embeddedRelayBrokerLocal(broker.server) || broker.mailboxStorageClass != "persistent" ||
		broker.stream == nil || broker.streamV2 == nil || broker.streamID != approved.PreviousV1.StreamID ||
		broker.streamV2ID != approved.V2.StreamID || broker.backupStore == "" ||
		broker.backupBudget != approved.PreviousV1 || broker.backupBudgetV2 != approved.V2 ||
		broker.backupDeviceMaxBytes != maxEnvelopeBytes || broker.backupMaxStoreBytes != approved.TotalStoreBytes ||
		broker.backupFirstContact == nil || *broker.backupFirstContact != first {
		return "", errEmbeddedRelayBroker
	}
	names := broker.jetstream.StreamNames(ctx)
	seenV1, seenV2 := false, false
	for name := range names.Name() {
		switch name {
		case broker.streamID:
			if seenV1 {
				return "", errEmbeddedRelayBroker
			}
			seenV1 = true
		case broker.streamV2ID:
			if seenV2 {
				return "", errEmbeddedRelayBroker
			}
			seenV2 = true
		default:
			return "", errEmbeddedRelayBroker
		}
	}
	if names.Err() != nil || !seenV1 || !seenV2 {
		return "", errEmbeddedRelayBroker
	}
	v1Config := jetstream.StreamConfig{
		Name: broker.streamID, Subjects: []string{relayBrokerSubject + "*"}, Storage: jetstream.FileStorage,
		Retention: jetstream.LimitsPolicy, Discard: jetstream.DiscardNew,
		MaxMsgs:  approved.PreviousV1.MaxRecords + firstRecords,
		MaxBytes: approved.PreviousV1.MaxBytes + firstBytes, MaxMsgsPerSubject: 1,
		MaxMsgSize: int32(max(maxEnvelopeBytes, first.MaxEnvelopeBytes) + relayBrokerMinPayloadCharge),
		Replicas:   1, MaxConsumers: 1, DenyDelete: true, DenyPurge: true,
		PersistMode: jetstream.DefaultPersistMode,
	}
	v2Config := jetstream.StreamConfig{
		Name: broker.streamV2ID, Subjects: []string{relayBrokerV2Subject + "*"}, Storage: jetstream.FileStorage,
		Retention: jetstream.LimitsPolicy, Discard: jetstream.DiscardNew,
		MaxMsgs: approved.V2.MaxRecords, MaxBytes: approved.V2.MaxBytes, MaxMsgsPerSubject: 1,
		MaxMsgSize: int32(maxEnvelopeBytes + relayBrokerMinPayloadCharge),
		Replicas:   1, MaxConsumers: 1, DenyDelete: false, DenyPurge: true,
		PersistMode: jetstream.DefaultPersistMode,
	}
	v1, err := broker.stream.Info(ctx)
	if err != nil || !exactEmbeddedRelayStreamInfo(v1, v1Config, false) {
		return "", errEmbeddedRelayBroker
	}
	v2, err := broker.streamV2.Info(ctx)
	if err != nil || !exactEmbeddedRelayStreamInfo(v2, v2Config, false) {
		return "", errEmbeddedRelayBroker
	}
	if ctx.Err() != nil {
		return "", errEmbeddedRelayBroker
	}
	return physicalDigest, nil
}
