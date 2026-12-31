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

func TestRelaySuccessorF6StoppedWorkersRequireDistinctProofAndExactRetry(t *testing.T) {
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
	genesis := testRelayAuthorityGenesis(t, fixture, authority)
	tx = fixture.tx(t)
	v4, err := authority.planRelayPreacceptMigration(t.Context(), tx, genesis, strings.Repeat("d", 64))
	if err != nil {
		t.Fatal(err)
	}
	_ = tx.Rollback()
	if err := authority.commitPreparedRelayPreacceptMigration(t.Context(), genesis, v4); err != nil {
		t.Fatal(err)
	}
	authority.protocol = 4
	tx = fixture.tx(t)
	v5, err := authority.planRelayDecisionHeadMigration(t.Context(), tx, v4, strings.Repeat("e", 64))
	if err != nil {
		t.Fatal(err)
	}
	_ = tx.Rollback()
	if err := authority.commitPreparedRelayDecisionHeadMigration(t.Context(), v4, v5); err != nil {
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
	frame := relayPreacceptPlanFrame{Version: 1, Binding: binding, Head: v5,
		Operation: strings.Repeat("f", 64), Nonce: strings.Repeat("1", 64), Key: hex.EncodeToString(key[:])}
	call := func(plan bool) ([]byte, error) {
		encoded, err := json.Marshal(frame)
		if err != nil {
			return nil, err
		}
		var output bytes.Buffer
		if plan {
			err = runRelaySuccessorPreKeyPlanWorker(t.Context(), room, bytes.NewReader(append(encoded, '\n')), &output)
		} else {
			err = runRelaySuccessorPreKeyCommitWorker(t.Context(), room, bytes.NewReader(append(encoded, '\n')), &output)
		}
		return output.Bytes(), err
	}
	sign := func(domain string) {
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
	sign(relayDecisionPlanRequestDomain)
	if output, err := call(true); err == nil || len(output) != 0 {
		t.Fatal("F5 proof planned F6")
	}
	sign(relaySuccessorPreKeyPlanRequestDomain)
	plannedWire, err := call(true)
	if err != nil {
		t.Fatal(err)
	}
	var planned relayPreacceptPlanFrame
	if err := json.Unmarshal(plannedWire, &planned); err != nil || planned.Successor == nil {
		t.Fatalf("bad F6 plan: %s (%v)", plannedWire, err)
	}
	want, err := relayHostMAC(key, append([]string{relaySuccessorPreKeyPlanResponseDomain},
		append(relayPreacceptPlanFields(planned), strconv.FormatInt(planned.Successor.Revision, 10),
			planned.Successor.Operation, planned.Successor.Digest)...)...)
	proof, _ := hex.DecodeString(planned.MAC)
	if err != nil || !bytes.Equal(want, proof) {
		t.Fatal("F6 plan response proof changed")
	}
	frame.Successor = planned.Successor
	testRelayMigrationVerifyHead(t, room, relayPreacceptPlanFrame{Version: 1, Binding: binding,
		Head: *planned.Successor, Nonce: frame.Nonce, Key: frame.Key}, 6, false)
	sign(relayDecisionCommitRequestDomain)
	if output, err := call(false); err == nil || len(output) != 0 {
		t.Fatal("F5 proof committed F6")
	}
	sign(relaySuccessorPreKeyCommitRequestDomain)
	first, err := call(false)
	if err != nil {
		t.Fatal(err)
	}
	testRelayMigrationVerifyHead(t, room, relayPreacceptPlanFrame{Version: 1, Binding: binding,
		Head: *planned.Successor, Nonce: frame.Nonce, Key: frame.Key}, 6, true)
	testRelayMigrationVerifyHead(t, room, relayPreacceptPlanFrame{Version: 1, Binding: binding,
		Head: v5, Nonce: frame.Nonce, Key: frame.Key}, 5, false)
	encoded, err := json.Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	if output := callStandaloneRelayMigrationWorker(t, room, "successor-prekey", encoded); !bytes.Equal(first, output) {
		t.Fatalf("standalone F6 retry changed receipt: %s", output)
	}
	second, err := call(false)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("F6 exact retry: %v", err)
	}
}
