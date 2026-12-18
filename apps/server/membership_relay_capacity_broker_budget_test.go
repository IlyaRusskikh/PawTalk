package main

import (
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayCapacityBrokerBudgetObservationRequiresExactPairedRows(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx := t.Context()
	stream, err := relaypolicy.DeviceMailboxBrokerStreamID(fixture.scope)
	if err != nil {
		t.Fatal(err)
	}
	device := relaypolicy.DeviceMailboxBrokerBudget{StreamID: stream, MaxRecords: 10,
		MaxBytes: 8192, PayloadOverheadBytes: 512, MarkerBytes: 512}
	first := relaypolicy.FirstContactBrokerBudget{MaxEnvelopeBytes: 32, MaxReservedBytes: 32,
		MaxReservations: 1, MaxRetainedReservations: 1, Resolutions: true}
	tx, err := fixture.runtime.store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_device_mailbox_broker_budget
		(relay_id,generation_id,stream_id,max_records,max_bytes,payload_overhead_bytes,marker_bytes)
		VALUES (?,?,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID, stream,
		device.MaxRecords, device.MaxBytes, device.PayloadOverheadBytes, device.MarkerBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := readRelayCapacityBrokerBudgetObservation(ctx, tx, fixture.scope); err == nil {
		t.Fatal("partial broker budget observation accepted")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_first_contact_broker_budget
		(relay_id,generation_id,max_envelope_bytes,max_reserved_bytes,max_reservations,max_retained_reservations,resolutions)
		VALUES (?,?,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID,
		first.MaxEnvelopeBytes, first.MaxReservedBytes, first.MaxReservations,
		first.MaxRetainedReservations, first.Resolutions); err != nil {
		t.Fatal(err)
	}
	observed, err := readRelayCapacityBrokerBudgetObservation(ctx, tx, fixture.scope)
	if err != nil || observed["state"] != "PINNED" {
		t.Fatalf("paired broker budget not observed: %v, %v", observed, err)
	}
	gotDevice := observed["device"].(map[string]any)
	gotFirst := observed["firstContact"].(map[string]any)
	if gotDevice["streamID"] != stream || gotDevice["maxBytes"] != "8192" ||
		gotFirst["maxReservedBytes"] != "32" || gotFirst["resolutions"] != "1" {
		t.Fatalf("broker observation changed physical plan: %v", observed)
	}
}
