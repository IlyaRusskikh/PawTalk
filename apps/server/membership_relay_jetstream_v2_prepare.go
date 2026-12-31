package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"strconv"

	"pawtalk/server/internal/relaypolicy"
)

const relayV2PhysicalConfigDomain = "pawtalk-relay-v2-physical-config-v1"

func relayV2PhysicalConfigDigest(splitDigest string, maxEnvelopeBytes int64) (string, error) {
	if !validHexID(splitDigest, 64) || maxEnvelopeBytes <= 0 || maxEnvelopeBytes > relayBrokerEnvelopeCeiling {
		return "", errEmbeddedRelayBroker
	}
	frame := relayV2PhysicalConfigDomain + "\x00" + splitDigest + "\x00" + strconv.FormatInt(maxEnvelopeBytes, 10)
	digest := sha256.Sum256([]byte(frame))
	return hex.EncodeToString(digest[:]), nil
}

// The caller holds the exclusive generation lease. This verifies a disposable
// copy, never opening the original NATS directory for recovery or repair.
func verifyStoppedRelayV2BrokerPhysical(ctx context.Context, generationStore string,
	scope relaypolicy.FriendCodeScope, approved relaypolicy.DeviceMailboxBudgetSplitApproval,
	maxEnvelopeBytes int64, firstContact relaypolicy.FirstContactBrokerBudget) (string, error) {
	digest, err := relaypolicy.DeviceMailboxBudgetSplitDigest(scope, approved)
	if err != nil || digest != approved.DecisionDigest || approved.NextV1 != approved.PreviousV1 {
		return "", errEmbeddedRelayBroker
	}
	_, firstBytes, err := firstContact.Capacity(approved.PreviousV1.PayloadOverheadBytes,
		approved.PreviousV1.MarkerBytes)
	if err != nil || firstBytes != approved.FirstContactBytes || approved.TotalStoreBytes <= 0 ||
		approved.TotalStoreBytes > (math.MaxInt64-(64<<20))/4 {
		return "", errEmbeddedRelayBroker
	}
	physicalDigest, err := relayV2PhysicalConfigDigest(digest, maxEnvelopeBytes)
	if err != nil {
		return "", err
	}
	copyDir, cleanup, err := copyStoppedRelayV2BrokerSnapshot(ctx, generationStore,
		approved.TotalStoreBytes*4+(64<<20))
	if err != nil {
		return "", err
	}
	defer cleanup()
	broker, err := openEmbeddedRelayBrokerForOwnerV2(ctx, copyDir, scope, approved.PreviousV1,
		approved.V2, maxEnvelopeBytes, &firstContact, false, false)
	if err != nil {
		return "", err
	}
	defer broker.Close()
	if !broker.V2Ready() || ctx.Err() != nil {
		return "", errEmbeddedRelayBroker
	}
	return physicalDigest, nil
}

// prepareStoppedRelayV2Broker is the physical half of the Host PREPARED F7
// transition. The caller must hold the exclusive generation lease and verify
// the exact committed F7 authority head before invoking it. No client runtime
// may use the broker until Host FINALIZE. The existing v1 stream is never
// modified; an empty v2 stream is created and verified through a fresh NATS
// startup. Repeating after a process crash is safe only while v2 is empty.
func prepareStoppedRelayV2Broker(ctx context.Context, generationStore string,
	scope relaypolicy.FriendCodeScope, approved relaypolicy.DeviceMailboxBudgetSplitApproval,
	maxEnvelopeBytes int64, firstContact relaypolicy.FirstContactBrokerBudget) error {
	digest, err := relaypolicy.DeviceMailboxBudgetSplitDigest(scope, approved)
	if err != nil || digest != approved.DecisionDigest || approved.NextV1 != approved.PreviousV1 {
		return errEmbeddedRelayBroker
	}
	_, firstBytes, err := firstContact.Capacity(approved.PreviousV1.PayloadOverheadBytes,
		approved.PreviousV1.MarkerBytes)
	if err != nil || firstBytes != approved.FirstContactBytes {
		return errEmbeddedRelayBroker
	}
	broker, err := openEmbeddedRelayBrokerForOwnerV2(ctx, generationStore, scope, approved.PreviousV1,
		approved.V2, maxEnvelopeBytes, &firstContact, false, true)
	if err != nil {
		return err
	}
	broker.Close()
	// A second startup checks durable stream configuration under the exact
	// newly approved combined physical store cap, including the old backlog.
	verified, err := openEmbeddedRelayBrokerForOwnerV2(ctx, generationStore, scope, approved.PreviousV1,
		approved.V2, maxEnvelopeBytes, &firstContact, false, false)
	if err != nil {
		return err
	}
	defer verified.Close()
	if !verified.V2Ready() {
		return errEmbeddedRelayBroker
	}
	return nil
}
