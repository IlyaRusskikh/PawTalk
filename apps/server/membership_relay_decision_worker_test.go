package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayDecisionV5StoppedWorkersRequireDistinctProofAndExactRetry(t *testing.T) {
	room := t.TempDir()
	store, err := openMembershipStore(filepath.Join(room, membershipDatabaseFile))
	if err != nil {
		t.Fatal(err)
	}
	binding := relayHostBinding{Project: "pawtalk-000000000001", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	authority := startupRelayAuthority(store, binding)
	tx, err := store.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.EnsureSchema(t.Context(), tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	fixture := &relaySessionTestFixture{store: store, scope: authority.scope}
	prior := testRelayAuthorityGenesis(t, fixture, authority)
	tx = fixture.tx(t)
	v4, err := authority.planRelayPreacceptMigration(t.Context(), tx, prior, strings.Repeat("d", 64))
	if err != nil {
		t.Fatal(err)
	}
	tx.Rollback()
	if err := authority.commitPreparedRelayPreacceptMigration(t.Context(), prior, v4); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(t.Context(), `PRAGMA user_version=`+strconv.Itoa(protectedStandaloneSchemaVersion)); err != nil {
		t.Fatal(err)
	}
	if err := store.db.Close(); err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	key[0] = 9
	frame := relayPreacceptPlanFrame{Version: 1, Binding: binding, Head: v4,
		Operation: strings.Repeat("e", 64), Nonce: strings.Repeat("f", 64), Key: hex.EncodeToString(key[:])}
	call := func(plan bool) ([]byte, error) {
		t.Helper()
		encoded, err := json.Marshal(frame)
		if err != nil {
			return nil, err
		}
		var output bytes.Buffer
		if plan {
			err = runRelayDecisionPlanWorker(t.Context(), room, bytes.NewReader(append(encoded, '\n')), &output)
		} else {
			err = runRelayDecisionCommitWorker(t.Context(), room, bytes.NewReader(append(encoded, '\n')), &output)
		}
		return output.Bytes(), err
	}
	sign := func(domain string) {
		t.Helper()
		fields := relayPreacceptPlanFields(frame)
		if frame.Successor != nil {
			fields = relayPreacceptCommitFields(frame)
		}
		mac, err := relayHostMAC(key, append([]string{domain}, fields...)...)
		if err != nil {
			t.Fatal(err)
		}
		frame.MAC = hex.EncodeToString(mac)
	}
	sign(relayPreacceptPlanRequestDomain)
	if output, err := call(true); err == nil || len(output) != 0 {
		t.Fatal("v4 proof authorized v5 planning")
	}
	sign(relayDecisionPlanRequestDomain)
	plannedWire, err := call(true)
	if err != nil {
		t.Fatal(err)
	}
	var planned relayPreacceptPlanFrame
	if err := json.Unmarshal(plannedWire, &planned); err != nil || planned.Successor == nil {
		t.Fatalf("bad v5 plan: %s (%v)", plannedWire, err)
	}
	want, err := relayHostMAC(key, append([]string{relayDecisionPlanResponseDomain},
		append(relayPreacceptPlanFields(planned), strconv.FormatInt(planned.Successor.Revision, 10),
			planned.Successor.Operation, planned.Successor.Digest)...)...)
	proof, _ := hex.DecodeString(planned.MAC)
	if err != nil || !bytes.Equal(want, proof) {
		t.Fatal("v5 plan response proof changed")
	}
	frame.Successor = planned.Successor
	testRelayMigrationVerifyHead(t, room, relayPreacceptPlanFrame{Version: 1, Binding: binding,
		Head: *planned.Successor, Nonce: frame.Nonce, Key: frame.Key}, 5, false)
	sign(relayPreacceptCommitRequestDomain)
	if output, err := call(false); err == nil || len(output) != 0 {
		t.Fatal("v4 commit proof authorized v5 commit")
	}
	sign(relayDecisionCommitRequestDomain)
	first, err := call(false)
	if err != nil {
		t.Fatal(err)
	}
	testRelayMigrationVerifyHead(t, room, relayPreacceptPlanFrame{Version: 1, Binding: binding,
		Head: *planned.Successor, Nonce: frame.Nonce, Key: frame.Key}, 5, true)
	testRelayMigrationVerifyHead(t, room, relayPreacceptPlanFrame{Version: 1, Binding: binding,
		Head: v4, Nonce: frame.Nonce, Key: frame.Key}, 4, false)
	encoded, err := json.Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	if output := callStandaloneRelayMigrationWorker(t, room, "decision", encoded); !bytes.Equal(first, output) {
		t.Fatalf("standalone decision exact retry changed receipt: %s", output)
	}
	second, err := call(false)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("exact commit retry: %v", err)
	}
	var receipt relayPreacceptPlanFrame
	if err := json.Unmarshal(first, &receipt); err != nil || receipt.Successor == nil || *receipt.Successor != *planned.Successor {
		t.Fatalf("bad v5 commit receipt: %s (%v)", first, err)
	}
}
