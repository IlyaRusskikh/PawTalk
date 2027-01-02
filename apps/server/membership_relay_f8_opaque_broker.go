package main

import (
	"context"
	"database/sql"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// Only opaque events and their reverse receipts use this view. The broker
// keeps its existing V1 keys and device-only V2 retirement rules.
type f8OpaqueBroker struct {
	broker *embeddedRelayBroker
	scope  relaypolicy.FriendCodeScope
	limits relaypolicy.OpaqueFriendLimits
}

func (route *f8OpaqueBroker) key(key string) (string, error) {
	if route == nil || route.broker == nil || !validHexID(key, 64) {
		return "", relaypolicy.ErrOpaqueFriendDenied
	}
	return "v2-" + key, nil
}

func (route *f8OpaqueBroker) Lookup(ctx context.Context, key string) (*relaypolicy.BrokerFriendRequest, error) {
	address, err := route.key(key)
	if err != nil {
		return nil, err
	}
	return route.broker.Lookup(ctx, address)
}

func (route *f8OpaqueBroker) PutIfAbsent(ctx context.Context, key string, ciphertext []byte, expires time.Time) error {
	address, err := route.key(key)
	if err != nil || int64(len(ciphertext)) > route.limits.MaxEnvelopeBytes {
		return relaypolicy.ErrOpaqueFriendDenied
	}
	return route.broker.PutIfAbsent(ctx, address, ciphertext, expires)
}

func (route *f8OpaqueBroker) Get(ctx context.Context, key string, sequence uint64, maxBytes int64) (*relaypolicy.FriendRequestBrokerDelivery, error) {
	address, err := route.key(key)
	if err != nil || maxBytes > route.limits.MaxEnvelopeBytes {
		return nil, relaypolicy.ErrOpaqueFriendDenied
	}
	return route.broker.Get(ctx, address, sequence, maxBytes)
}

func (route *f8OpaqueBroker) Delete(ctx context.Context, key string, sequence uint64) error {
	address, err := route.key(key)
	if err != nil {
		return err
	}
	return route.broker.Delete(ctx, address, sequence)
}

func (route *f8OpaqueBroker) ConfirmAbsent(ctx context.Context, key string, expected relaypolicy.BrokerFriendRequest) error {
	address, err := route.key(key)
	if err != nil || expected.CiphertextBytes > route.limits.MaxEnvelopeBytes {
		return relaypolicy.ErrOpaqueFriendDenied
	}
	return route.broker.ConfirmAbsent(ctx, address, expected)
}

// A terminal marker remains charged for the generation. Reserve one record
// and the full physical charge for the reverse receipt of every event.
func f8OpaqueBudgetFits(limits relaypolicy.OpaqueFriendLimits, budget relaypolicy.DeviceMailboxBrokerBudget) bool {
	if limits.MaxRetainedEvents <= 0 || limits.MaxRetainedEvents > budget.MaxRecords/2 ||
		limits.MaxEnvelopeBytes <= 0 || limits.MaxReservedBytes/limits.MaxEnvelopeBytes/2 < limits.MaxRetainedEvents ||
		budget.PayloadOverheadBytes < relayBrokerMinPayloadCharge || budget.MarkerBytes < relayBrokerMinMarkerCharge {
		return false
	}
	perRecord := budget.MaxBytes / limits.MaxRetainedEvents / 2
	return perRecord >= limits.MaxEnvelopeBytes &&
		perRecord-limits.MaxEnvelopeBytes >= budget.PayloadOverheadBytes &&
		perRecord-limits.MaxEnvelopeBytes-budget.PayloadOverheadBytes >= budget.MarkerBytes
}

// No durable routing discriminator exists for previous opaque rows. Never
// reinterpret them after a restart or silently fall back to the legacy stream.
func requireEmptyF8OpaqueLedger(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope) error {
	var schema int
	if err := tx.QueryRowContext(ctx, "SELECT version FROM main.relay_policy_schema WHERE id=1").Scan(&schema); err != nil || schema != 6 {
		return relaypolicy.ErrOpaqueFriendJournal
	}
	var occupied bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.relay_friend_opaque_events)
		OR EXISTS(SELECT 1 FROM main.relay_friend_opaque_receipts)
		OR EXISTS(SELECT 1 FROM main.relay_friend_opaque_event_released)
		OR EXISTS(SELECT 1 FROM main.relay_friend_opaque_receipt_released)
		OR EXISTS(SELECT 1 FROM main.relay_device_mailbox_broker_slots_v2
			WHERE relay_id=? AND generation_id=?)`, scope.RelayID, scope.GenerationID).Scan(&occupied); err != nil || occupied {
		return relaypolicy.ErrOpaqueFriendJournal
	}
	return nil
}

// Run only after the F8 owner has verified the Host-approved split and live
// physical broker. A smaller fixture can still prove issuer availability.
func (mailbox *relayDeviceMailbox) qualifyF8OpaqueBroker(ctx context.Context, broker *embeddedRelayBroker) error {
	if !relayF8IssuerQAQualified || !relayStockCommonCommunityNativeQualified ||
		mailbox.gate == nil || mailbox.gate.authority.protocol != 8 || mailbox.broker != broker ||
		broker == nil || !broker.V2Ready() || !mailbox.qualifiedOpaqueFriendCapacityBase() {
		return relaypolicy.ErrOpaqueFriendDenied
	}
	scope := mailbox.gate.authority.scope
	if err := mailbox.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return requireEmptyF8OpaqueLedger(ctx, tx, scope)
	}); err != nil {
		return err
	}
	info, err := broker.streamV2.Info(ctx)
	if err != nil || info == nil || info.State.Msgs != 0 || info.State.Bytes != 0 ||
		info.State.LastSeq != 0 || info.State.Lost != nil {
		return relaypolicy.ErrOpaqueFriendJournal
	}
	limits := *mailbox.opaqueFriendLimits
	if f8OpaqueBudgetFits(limits, broker.backupBudgetV2) {
		broker.f8Opaque = &f8OpaqueBroker{broker: broker, scope: scope, limits: limits}
	}
	return nil
}

func (mailbox relayDeviceMailbox) opaqueBroker() relayDeviceBroker {
	if mailbox.gate == nil || mailbox.gate.authority.protocol != 8 {
		return mailbox.broker
	}
	route := mailbox.f8OpaqueCleanupBroker()
	if route == nil || !mailbox.friendDecisionV7Qualified {
		return nil
	}
	return route
}

// Cleanup is installed before the HTTP issuer is attached. It cannot grant
// access and must retain the original Host observation through release.
func (mailbox relayDeviceMailbox) f8OpaqueCleanupBroker() *f8OpaqueBroker {
	broker, ok := mailbox.broker.(*embeddedRelayBroker)
	if !relayF8IssuerQAQualified || !relayStockCommonCommunityNativeQualified ||
		!ok || broker == nil || broker.f8Opaque == nil || mailbox.gate == nil ||
		mailbox.gate.authority.protocol != 8 || broker.f8Opaque.scope != mailbox.gate.authority.scope ||
		!mailbox.qualifiedOpaqueFriendCapacityBase() || *mailbox.opaqueFriendLimits != broker.f8Opaque.limits {
		return nil
	}
	return broker.f8Opaque
}

func (route *f8OpaqueBroker) verifyCheckpoint(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	lookup func(context.Context, string) (*relaypolicy.BrokerFriendRequest, bool, error)) (uint64, error) {
	if route == nil || route.broker == nil || tx == nil || scope != route.scope || lookup == nil ||
		!f8OpaqueBudgetFits(route.limits, route.broker.backupBudgetV2) {
		return 0, relaypolicy.ErrOpaqueFriendJournal
	}
	var invalid bool
	if err := tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM main.relay_policy_schema WHERE id=1 AND version=6)
		OR EXISTS(SELECT 1 FROM main.relay_friend_opaque_events AS e
			LEFT JOIN main.relay_friend_decision_v7_lease_markers AS m USING (relay_id,generation_id,secret_digest)
			WHERE e.relay_id<>? OR e.generation_id<>? OR m.secret_digest IS NULL)
		OR EXISTS(SELECT 1 FROM main.relay_friend_opaque_receipts WHERE relay_id<>? OR generation_id<>?)
		OR EXISTS(SELECT 1 FROM main.relay_friend_opaque_event_released WHERE relay_id<>? OR generation_id<>?)
		OR EXISTS(SELECT 1 FROM main.relay_friend_opaque_receipt_released WHERE relay_id<>? OR generation_id<>?)
		OR EXISTS(SELECT 1 FROM main.relay_device_mailbox_broker_slots_v2
			WHERE relay_id=? AND generation_id=?)`,
		scope.RelayID, scope.GenerationID, scope.RelayID, scope.GenerationID,
		scope.RelayID, scope.GenerationID, scope.RelayID, scope.GenerationID,
		scope.RelayID, scope.GenerationID).Scan(&invalid); err != nil || invalid {
		return 0, relaypolicy.ErrOpaqueFriendJournal
	}
	return relaypolicy.VerifyOpaqueFriendBrokerCheckpoint(ctx, tx, scope, route.limits,
		func(ctx context.Context, key string) (*relaypolicy.BrokerFriendRequest, bool, error) {
			address, err := route.key(key)
			if err != nil {
				return nil, false, err
			}
			return lookup(ctx, address)
		})
}
