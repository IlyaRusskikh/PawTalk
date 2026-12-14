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
	if _, err := readRelayWindowsCapacityObservation(t.Context(), store, binding); err == nil {
		t.Fatal("missing schema was treated as virgin S/C")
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
		F map[string]string `json:"f"`
		S any               `json:"s"`
		C any               `json:"c"`
	}
	if json.Unmarshal(raw, &observation) != nil || observation.F["operation"] != fixture.initial.Operation ||
		observation.F["digest"] != fixture.initial.Digest || observation.S != nil || observation.C != nil {
		t.Fatalf("incorrect absent S/C snapshot: %s", raw)
	}
	if _, err := readRelayWindowsCapacityObservation(t.Context(), store, relayHostBinding{Project: binding.Project,
		RelayID: strings.Repeat("0", 64), Generation: binding.Generation, RuntimeID: binding.RuntimeID}); err == nil {
		t.Fatal("foreign Relay scope read local F")
	}
}

func TestWindowsOrdinaryCapacityObservationMACMatchesHostVector(t *testing.T) {
	var key [32]byte
	for i := range key { key[i] = byte(i) }
	if got := relayWindowsCapacityObservationMAC(key, strings.Repeat("ab",32), []byte("test"));
		got != "f09dbbe91d1d49f934f9726dc8609ac7f5388b61c5ed1a4b4ed636ac00b5e301" { t.Fatalf("wire MAC %s",got) }
}
