//go:build windows

package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func testWindowsRelayCapacityPopulatedObservation(t *testing.T,
	binding windowsRelayWorkerBinding) ([]byte, map[string]any) {
	t.Helper()
	command := testWindowsRelayCapacityCommand("DRAIN", "1")
	digest, err := windowsRelayCapacityCommandDigest(command)
	if err != nil {
		t.Fatal(err)
	}
	s := map[string]string{"schemaVersion": "1", "hostAuthorityID": strings.Repeat("1", 64),
		"authorityEpoch": strings.Repeat("2", 64), "relayID": binding.RelayID,
		"relayGeneration": binding.Generation, "capacityRevision": "1",
		"policyDigest": strings.Repeat("4", 64), "capacityHeadDigest": strings.Repeat("8", 64)}
	value := map[string]any{"wireVersion": "2", "schema": "POPULATED",
		"f": map[string]string{"revision": "1", "operation": strings.Repeat("9", 64),
			"digest": strings.Repeat("3", 64)}, "s": s,
		"c": map[string]any{"commandRevision": "1", "commandDigest": digest, "command": command}}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw, command
}

func TestWindowsRelayCapacityPopulatedSnapshotIsPinnedAndExact(t *testing.T) {
	binding := windowsRelayWorkerBinding{Project: "pawtalk-123456789abc", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	raw, command := testWindowsRelayCapacityPopulatedObservation(t, binding)
	if !validWindowsRelayCapacityObservation(raw, binding) {
		t.Fatal("valid populated observation rejected")
	}
	seenAt := time.Now()
	snapshot := windowsRelayCapacityParsePopulatedSnapshot(raw, binding, 4, seenAt)
	digest, _ := windowsRelayCapacityCommandDigest(command)
	if snapshot == nil || snapshot.sequence != 4 || !snapshot.seenAt.Equal(seenAt) ||
		!snapshot.matchesCommand(command, "1", digest) {
		t.Fatal("populated S/C was not parsed exactly")
	}
	if snapshot.matchesCommand(command, "2", digest) || snapshot.matchesCommand(command, "1", strings.Repeat("f", 64)) {
		t.Fatal("foreign Server C accepted")
	}
	changed := testWindowsRelayCapacityCommand("DRAIN", "1")
	changed["operationID"] = strings.Repeat("f", 64)
	if snapshot.matchesCommand(changed, "1", digest) {
		t.Fatal("foreign command accepted")
	}
	historical := strings.Replace(string(raw), `"digest":"`+strings.Repeat("3", 64)+`"`,
		`"digest":"`+strings.Repeat("f", 64)+`"`, 1)
	historicalSnapshot := windowsRelayCapacityParsePopulatedSnapshot([]byte(historical), binding, 5, seenAt)
	if historicalSnapshot == nil || historicalSnapshot.matchesCommand(command, "1", digest) ||
		!historicalSnapshot.matchesStoredCommand(command, "1", digest) {
		t.Fatal("historical C must be retained but cannot claim current F")
	}
	corrupt := strings.Replace(string(raw), `"capacityHeadDigest":"`+strings.Repeat("8", 64)+`"`,
		`"capacityHeadDigest":"`+strings.Repeat("0", 64)+`"`, 1)
	if windowsRelayCapacityParsePopulatedSnapshot([]byte(corrupt), binding, 4, seenAt) != nil {
		t.Fatal("invalid S head parsed")
	}

	session, err := newWindowsRelayCommunityAuthoritySession(strings.Repeat("d", 64), binding, "",
		func(context.Context, []byte, func() bool) ([]byte, error) {
			return nil, errWindowsRelayCommunityAuthority
		})
	if err != nil {
		t.Fatal(err)
	}
	defer session.clear()
	if _, err := session.handle(t.Context(), []byte(`{"operation":"bootstrap","runtimeInstanceID":"`+
		strings.Repeat("d", 64)+`"}`), func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	challenge, err := session.handle(t.Context(), []byte(`{"operation":"capacity-challenge"}`), func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	var ticket struct {
		Nonce string `json:"nonce"`
	}
	if json.Unmarshal(challenge, &ticket) != nil || !windowsRelayCapacityRecordHex(ticket.Nonce, false) {
		t.Fatal("no challenge")
	}
	frame := windowsRelayCapacityObservationFrame{Operation: "capacity-observe", Nonce: ticket.Nonce,
		Observation: raw, MAC: windowsRelayCapacityObservationMAC(session.secret, ticket.Nonce, raw)}
	request, _ := json.Marshal(frame)
	if _, err := session.handle(t.Context(), request, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	stored := session.populatedSnapshot.Load()
	if stored == nil || !stored.matchesCommand(command, "1", digest) || session.capacitySnapshot.Load() != nil {
		t.Fatal("signed populated response was not retained separately from absent S/C")
	}
	session.clear()
	if session.populatedSnapshot.Load() != nil {
		t.Fatal("cleared session retained Server S/C")
	}
}
