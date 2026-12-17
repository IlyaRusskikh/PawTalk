//go:build windows

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWindowsOrdinaryCapacityObservationReadsOneSnapshotWithoutGenesis(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	binding := relayHostBinding{Project: "pawtalk-123456789abc", RelayID: fixture.scope.RelayID,
		Generation: fixture.scope.GenerationID, RuntimeID: strings.Repeat("9", 32)}
	store := fixture.runtime.store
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
	raw, err = readRelayWindowsCapacityObservation(t.Context(), store, binding)
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(raw, &observation) != nil || observation.Schema != "POPULATED" ||
		observation.S == nil || observation.C == nil {
		t.Fatalf("populated S/C was not observed: %s", raw)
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
