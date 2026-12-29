package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayPreacceptStoppedWorkerProvesPlanWithoutChangingRoom(t *testing.T) {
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
	if err := store.db.Close(); err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	key[0] = 9
	request := relayPreacceptPlanFrame{Version: 1, Binding: binding, Head: prior,
		Operation: strings.Repeat("d", 64), Nonce: strings.Repeat("e", 64), Key: hex.EncodeToString(key[:])}
	mac, err := relayHostMAC(key, append([]string{relayPreacceptPlanRequestDomain}, relayPreacceptPlanFields(request)...)...)
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(mac)
	call := func(frame relayPreacceptPlanFrame) ([]byte, error) {
		encoded, err := json.Marshal(frame)
		if err != nil {
			return nil, err
		}
		var output bytes.Buffer
		err = runRelayPreacceptPlanWorker(t.Context(), room, bytes.NewReader(append(encoded, '\n')), &output)
		return output.Bytes(), err
	}
	responseBytes, err := call(request)
	if err != nil {
		t.Fatal(err)
	}
	var response relayPreacceptPlanFrame
	if err := json.Unmarshal(responseBytes, &response); err != nil || response.Successor == nil ||
		response.Successor.Revision != prior.Revision+1 || response.Successor.Operation != request.Operation {
		t.Fatalf("bad stopped migration proof: %s (%v)", responseBytes, err)
	}
	wantFields := append(relayPreacceptPlanFields(request),
		"2", response.Successor.Operation, response.Successor.Digest)
	want, err := relayHostMAC(key, append([]string{relayPreacceptPlanResponseDomain}, wantFields...)...)
	proof, _ := hex.DecodeString(response.MAC)
	if err != nil || !bytes.Equal(proof, want) {
		t.Fatal("plan proof did not bind the exact v3 predecessor and v4 successor")
	}
	request.Operation = strings.Repeat("f", 64)
	if output, err := call(request); err == nil || len(output) != 0 {
		t.Fatal("altered operation reused a signed stopped plan")
	}
	request.Operation = strings.Repeat("d", 64)
	request.Head.Digest = strings.Repeat("f", 64)
	validWrongHead, err := relayHostMAC(key, append([]string{relayPreacceptPlanRequestDomain}, relayPreacceptPlanFields(request)...)...)
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(validWrongHead)
	if output, err := call(request); err == nil || len(output) != 0 {
		t.Fatal("signed stale predecessor produced a stopped plan")
	}
	db, err := openMembershipReadOnly(filepath.Join(room, membershipDatabaseFile))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	current := relayAuthorityDatabase{db: db, scope: authority.scope, maxRows: relayStartupMaxAuthorityRows}
	if head, err := current.readStartupHead(context.Background()); err != nil || head != prior {
		t.Fatalf("stopped plan modified committed v3 head: %+v, %v", head, err)
	}
	check, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer check.Rollback()
	if present, err := relayOpaqueAuthorityTables(t.Context(), check); err != nil || present {
		t.Fatalf("stopped plan installed preaccept tables: %v, %v", present, err)
	}
}
