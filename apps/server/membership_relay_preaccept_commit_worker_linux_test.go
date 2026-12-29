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

func TestRelayPreacceptStoppedCommitWorkerExactRetry(t *testing.T) {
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
	prepared, err := authority.planRelayPreacceptMigration(t.Context(), tx, prior, strings.Repeat("d", 64))
	if err != nil {
		t.Fatal(err)
	}
	tx.Rollback()
	if _, err := store.db.ExecContext(t.Context(), `PRAGMA user_version=`+strconv.Itoa(protectedStandaloneSchemaVersion)); err != nil {
		t.Fatal(err)
	}
	if err := store.db.Close(); err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	key[0] = 9
	request := relayPreacceptPlanFrame{Version: 1, Binding: binding, Head: prior,
		Operation: prepared.Operation, Nonce: strings.Repeat("e", 64), Key: hex.EncodeToString(key[:]),
		Successor: &prepared}
	sign := func() {
		t.Helper()
		mac, err := relayHostMAC(key, append([]string{relayPreacceptCommitRequestDomain}, relayPreacceptCommitFields(request)...)...)
		if err != nil {
			t.Fatal(err)
		}
		request.MAC = hex.EncodeToString(mac)
	}
	call := func() ([]byte, error) {
		t.Helper()
		encoded, err := json.Marshal(request)
		if err != nil {
			return nil, err
		}
		var output bytes.Buffer
		err = runRelayPreacceptCommitWorker(t.Context(), room, bytes.NewReader(append(encoded, '\n')), &output)
		return output.Bytes(), err
	}
	wrong := prepared
	wrong.Digest = strings.Repeat("f", 64)
	request.Successor = &wrong
	sign()
	if output, err := call(); err == nil || len(output) != 0 {
		t.Fatal("wrong prepared successor changed the stopped room")
	}
	request.Successor = &prepared
	sign()
	first, err := call()
	if err != nil {
		t.Fatal(err)
	}
	second, err := call()
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("exact lost-response retry changed receipt: %v", err)
	}
	var response relayPreacceptPlanFrame
	if err := json.Unmarshal(first, &response); err != nil || response.Successor == nil || *response.Successor != prepared {
		t.Fatalf("wrong stopped commit receipt: %s (%v)", first, err)
	}
	want, err := relayHostMAC(key, append([]string{relayPreacceptCommitResponseDomain}, relayPreacceptCommitFields(response)...)...)
	proof, _ := hex.DecodeString(response.MAC)
	if err != nil || !bytes.Equal(want, proof) {
		t.Fatal("stopped commit receipt MAC changed")
	}
}
