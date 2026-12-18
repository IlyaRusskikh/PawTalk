package main

import (
	"context"
	"database/sql"
	"errors"
	"strconv"

	"pawtalk/server/internal/relaypolicy"
)

var errRelayCapacityBrokerBudgetObservation = errors.New("unqualified Relay broker budget observation")

// readRelayCapacityBrokerBudgetObservation verifies both physical budgets in
// the same SQLite snapshot as F. Partial rows cannot authorize a first policy.
func readRelayCapacityBrokerBudgetObservation(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope) (map[string]any, error) {
	var device relaypolicy.DeviceMailboxBrokerBudget
	deviceErr := tx.QueryRowContext(ctx, `SELECT stream_id,max_records,max_bytes,payload_overhead_bytes,marker_bytes
		FROM main.relay_device_mailbox_broker_budget WHERE relay_id=? AND generation_id=?`,
		scope.RelayID, scope.GenerationID).Scan(&device.StreamID, &device.MaxRecords, &device.MaxBytes,
		&device.PayloadOverheadBytes, &device.MarkerBytes)
	var first relaypolicy.FirstContactBrokerBudget
	firstErr := tx.QueryRowContext(ctx, `SELECT max_envelope_bytes,max_reserved_bytes,max_reservations,
		max_retained_reservations,resolutions FROM main.relay_first_contact_broker_budget
		WHERE relay_id=? AND generation_id=?`, scope.RelayID, scope.GenerationID).
		Scan(&first.MaxEnvelopeBytes, &first.MaxReservedBytes, &first.MaxReservations,
			&first.MaxRetainedReservations, &first.Resolutions)
	if (deviceErr != nil && !errors.Is(deviceErr, sql.ErrNoRows)) ||
		(firstErr != nil && !errors.Is(firstErr, sql.ErrNoRows)) ||
		(deviceErr == nil) != (firstErr == nil) {
		return nil, errRelayCapacityBrokerBudgetObservation
	}
	if deviceErr != nil {
		return map[string]any{"state": "ABSENT"}, nil
	}
	devicePinned, deviceErr := relaypolicy.InspectDeviceMailboxBrokerBudget(ctx, tx, scope, device)
	firstPinned, firstErr := relaypolicy.InspectFirstContactBrokerBudget(ctx, tx, scope, first)
	if deviceErr != nil || firstErr != nil || !devicePinned || !firstPinned ||
		first.MaxEnvelopeBytes > relayBrokerEnvelopeCeiling ||
		first.MaxEnvelopeBytes > device.MaxBytes-device.PayloadOverheadBytes {
		return nil, errRelayCapacityBrokerBudgetObservation
	}
	if _, _, err := first.Capacity(device.PayloadOverheadBytes, device.MarkerBytes); err != nil {
		return nil, errRelayCapacityBrokerBudgetObservation
	}
	resolutions := "0"
	if first.Resolutions {
		resolutions = "1"
	}
	return map[string]any{"state": "PINNED", "device": map[string]any{
		"streamID": device.StreamID, "maxRecords": strconv.FormatInt(device.MaxRecords, 10),
		"maxBytes":             strconv.FormatInt(device.MaxBytes, 10),
		"payloadOverheadBytes": strconv.FormatInt(device.PayloadOverheadBytes, 10),
		"markerBytes":          strconv.FormatInt(device.MarkerBytes, 10)},
		"firstContact": map[string]any{
			"maxEnvelopeBytes":        strconv.FormatInt(first.MaxEnvelopeBytes, 10),
			"maxReservedBytes":        strconv.FormatInt(first.MaxReservedBytes, 10),
			"maxReservations":         strconv.FormatInt(first.MaxReservations, 10),
			"maxRetainedReservations": strconv.FormatInt(first.MaxRetainedReservations, 10),
			"resolutions":             resolutions}}, nil
}
