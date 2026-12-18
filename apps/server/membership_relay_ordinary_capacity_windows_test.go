//go:build windows

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestWindowsOrdinaryCapacityObservationReadsOneSnapshotWithoutGenesis(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	binding := relayHostBinding{Project: "pawtalk-123456789abc", RelayID: fixture.scope.RelayID,
		Generation: fixture.scope.GenerationID, RuntimeID: strings.Repeat("9", 32)}
	store := fixture.runtime.store
	if relayWindowsResourcesSchemaEmpty(t.Context(), store, binding) {
		t.Fatal("resource offer accepted before schema confirmation")
	}
	if pinned, err := relayWindowsCapacityBudgetsPinned(t.Context(), store, binding); err != nil || pinned {
		t.Fatalf("uninitialized broker budgets were treated as pinned: %v, %v", pinned, err)
	}
	initial, err := readRelayWindowsCapacityObservation(t.Context(), store, binding)
	if err != nil {
		t.Fatal(err)
	}
	var missing struct {
		WireVersion string `json:"wireVersion"`
		Schema      string `json:"schema"`
		S           any    `json:"s"`
		C           any    `json:"c"`
	}
	if json.Unmarshal(initial, &missing) != nil || missing.WireVersion != "2" || missing.Schema != "ABSENT" || missing.S != nil || missing.C != nil {
		t.Fatalf("missing table must only be observed as absent: %s", initial)
	}
	if _, err := store.db.ExecContext(t.Context(), `PRAGMA journal_mode=WAL`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(t.Context(), `PRAGMA synchronous=FULL`); err != nil {
		t.Fatal(err)
	}
	if err := store.createRelayCapacityProjectionTable(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !relayWindowsResourcesSchemaEmpty(t.Context(), store, binding) {
		t.Fatal("confirmed empty schema was not eligible for closed resource transfer")
	}
	raw, err := readRelayWindowsCapacityObservation(t.Context(), store, binding)
	if err != nil {
		t.Fatal(err)
	}
	var observation struct {
		WireVersion string            `json:"wireVersion"`
		F           map[string]string `json:"f"`
		Schema      string            `json:"schema"`
		S           any               `json:"s"`
		C           any               `json:"c"`
	}
	if json.Unmarshal(raw, &observation) != nil || observation.F["operation"] != fixture.initial.Operation ||
		observation.F["digest"] != fixture.initial.Digest || observation.WireVersion != "2" || observation.Schema != "EMPTY" ||
		observation.S != nil || observation.C != nil {
		t.Fatalf("incorrect absent S/C snapshot: %s", raw)
	}
	if _, err := readRelayWindowsCapacityObservation(t.Context(), store, relayHostBinding{Project: binding.Project,
		RelayID: strings.Repeat("0", 64), Generation: binding.Generation, RuntimeID: binding.RuntimeID}); err == nil {
		t.Fatal("foreign Relay scope read local F")
	}
	command := map[string]any{"wireVersion": "1", "commandRevision": "1", "operationID": strings.Repeat("1", 64),
		"desiredState": "DRAIN", "hostAuthorityID": strings.Repeat("2", 64), "authorityEpoch": strings.Repeat("3", 64),
		"hostAuthorityHead": fixture.initial.Digest, "relayID": binding.RelayID, "relayGeneration": binding.Generation,
		"capacityRevision": "1", "policyDigest": strings.Repeat("4", 64),
		"runtimeInstanceID": strings.Repeat("5", 64), "sessionNonce": strings.Repeat("6", 64)}
	projection := map[string]any{"schemaVersion": "1", "hostAuthorityID": command["hostAuthorityID"],
		"authorityEpoch": command["authorityEpoch"], "relayID": binding.RelayID,
		"relayGeneration": binding.Generation, "capacityRevision": "1",
		"policyDigest": command["policyDigest"], "capacityHeadDigest": strings.Repeat("7", 64)}
	commandRaw, _ := json.Marshal(command)
	projectionRaw, _ := json.Marshal(projection)
	commandDigest := relayCapacityDigest(relayCapacityCommandDomain, commandRaw)
	if _, err := store.db.ExecContext(t.Context(), `INSERT INTO relay_capacity_projection
		(id,schema_version,projection,command,command_revision,command_digest) VALUES(1,1,?,?,1,?)`,
		projectionRaw, commandRaw, commandDigest); err != nil {
		t.Fatal(err)
	}
	if relayWindowsResourcesSchemaEmpty(t.Context(), store, binding) {
		t.Fatal("populated policy was treated as first-resource bootstrap")
	}
	raw, err = readRelayWindowsCapacityObservation(t.Context(), store, binding)
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(raw, &observation) != nil || observation.Schema != "POPULATED" ||
		observation.S == nil || observation.C == nil {
		t.Fatalf("populated S/C was not observed: %s", raw)
	}
	if _, err := readRelayWindowsCapacityProofObservation(t.Context(), store, binding); err == nil {
		t.Fatal("OPEN proof observed absent broker budgets")
	}
	stream, err := relaypolicy.DeviceMailboxBrokerStreamID(fixture.scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(t.Context(), `INSERT INTO relay_device_mailbox_broker_budget
		(relay_id,generation_id,stream_id,max_records,max_bytes,payload_overhead_bytes,marker_bytes)
		VALUES (?,?,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID, stream, 10, 8192, 512, 512); err != nil {
		t.Fatal(err)
	}
	if _, err := readRelayWindowsCapacityProofObservation(t.Context(), store, binding); err == nil {
		t.Fatal("OPEN proof observed a partial broker budget")
	}
	if _, err := relayWindowsCapacityBudgetsPinned(t.Context(), store, binding); err == nil {
		t.Fatal("partial broker budget did not stop automatic v3 observation")
	}
	if _, err := store.db.ExecContext(t.Context(), `DELETE FROM relay_device_mailbox_broker_budget
		WHERE relay_id=? AND generation_id=?`, fixture.scope.RelayID, fixture.scope.GenerationID); err != nil {
		t.Fatal(err)
	}
	budgetHead, err := fixture.gate.change(t.Context(), strings.Repeat("b", 64), func(ctx context.Context, tx *sql.Tx) error {
		if err := relaypolicy.ProvisionDeviceMailboxBrokerBudget(ctx, tx, fixture.scope,
			relaypolicy.DeviceMailboxBrokerBudget{StreamID: stream, MaxRecords: 10, MaxBytes: 8192,
				PayloadOverheadBytes: 512, MarkerBytes: 512}); err != nil {
			return err
		}
		return relaypolicy.ProvisionFirstContactBrokerBudget(ctx, tx, fixture.scope,
			relaypolicy.FirstContactBrokerBudget{MaxEnvelopeBytes: 32, MaxReservedBytes: 32,
				MaxReservations: 1, MaxRetainedReservations: 1, Resolutions: true})
	})
	if err != nil {
		t.Fatal(err)
	}
	if pinned, err := relayWindowsCapacityBudgetsPinned(t.Context(), store, binding); err != nil || !pinned {
		t.Fatalf("qualified broker budgets did not select v3 observation: %v, %v", pinned, err)
	}
	budgetTx, err := store.db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	observedBudgets, budgetErr := readRelayCapacityBrokerBudgetObservation(t.Context(), budgetTx, fixture.scope)
	checkedF, fErr := (relayAuthorityDatabase{db: store.db, scope: fixture.scope,
		maxRows: relayStartupMaxAuthorityRows}).current(t.Context(), budgetTx)
	checkedSchema, _, schemaErr := readRelayCapacitySchemaSnapshotTx(t.Context(), budgetTx)
	_ = budgetTx.Rollback()
	if budgetErr != nil || observedBudgets["state"] != "PINNED" || fErr != nil ||
		checkedF != budgetHead || schemaErr != nil || checkedSchema != relayCapacitySchemaPopulated {
		t.Fatalf("test snapshot was not qualified: budgets=%v/%v F=%v/%v S=%v/%v",
			observedBudgets, budgetErr, checkedF, fErr, checkedSchema, schemaErr)
	}
	proofRaw, err := readRelayWindowsCapacityProofObservation(t.Context(), store, binding)
	var proofObservation struct {
		WireVersion string         `json:"wireVersion"`
		F           map[string]any `json:"f"`
		Budgets     map[string]any `json:"brokerBudgets"`
	}
	if err != nil || json.Unmarshal(proofRaw, &proofObservation) != nil ||
		proofObservation.WireVersion != "3" || proofObservation.F["digest"] != budgetHead.Digest ||
		proofObservation.Budgets["state"] != "PINNED" {
		t.Fatalf("OPEN proof did not bind F and both budgets: %v, %s", err, proofRaw)
	}
	if _, err := store.db.ExecContext(t.Context(), `DROP TABLE relay_capacity_projection`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(t.Context(), `CREATE TABLE relay_capacity_projection (id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if _, err := readRelayWindowsCapacityObservation(t.Context(), store, binding); err == nil {
		t.Fatal("foreign capacity schema was observed as empty")
	}
}

func TestWindowsOrdinaryCapacityObservationMACMatchesHostVector(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	if got := relayWindowsCapacityObservationMAC(key, strings.Repeat("ab", 32), []byte("test")); got != "f09dbbe91d1d49f934f9726dc8609ac7f5388b61c5ed1a4b4ed636ac00b5e301" {
		t.Fatalf("wire MAC %s", got)
	}
}
