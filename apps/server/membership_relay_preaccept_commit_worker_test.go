package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

// Exercise the one-shot wrapper in a child process. The core worker test alone
// cannot detect a platform gate or an incorrect data-directory selection.
func callStandaloneRelayMigrationWorker(t *testing.T, room, kind string, payload []byte) []byte {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestRelayMigrationCommitWorkerSubprocess$")
	cmd.Env = append(os.Environ(), "PAWTALK_DATA_DIR="+room, "PAWTALK_TEST_COMMIT_HELPER="+kind)
	cmd.Stdin = bytes.NewReader(append(payload, '\n'))
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("standalone %s commit worker: %v (%s)", kind, err, output)
	}
	return output
}

func TestRelayMigrationCommitWorkerSubprocess(t *testing.T) {
	var err error
	switch os.Getenv("PAWTALK_TEST_COMMIT_HELPER") {
	case "":
		return
	case "preaccept":
		err = runStandaloneRelayPreacceptCommitWorker()
	case "decision":
		err = runStandaloneRelayDecisionCommitWorker()
	case "successor-prekey":
		err = runStandaloneRelaySuccessorPreKeyCommitWorker()
	case "v2-budget":
		err = runStandaloneRelayV2BudgetCommitWorker()
	case "f7-lease-marker":
		err = runStandaloneRelayF7LeaseMarkerCommitWorker()
	case "preaccept-verify-head":
		err = runStandaloneRelayPreacceptVerifyHeadWorker()
	case "decision-verify-head":
		err = runStandaloneRelayDecisionVerifyHeadWorker()
	case "successor-prekey-verify-head":
		err = runStandaloneRelaySuccessorPreKeyVerifyHeadWorker()
	case "v2-budget-verify-head":
		err = runStandaloneRelayV2BudgetVerifyHeadWorker()
	case "f7-lease-marker-verify-head":
		err = runStandaloneRelayF7LeaseMarkerVerifyHeadWorker()
	default:
		err = errRelayServerAuthorityMismatch
	}
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	os.Exit(0)
}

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
	testRelayMigrationVerifyHead(t, room, relayPreacceptPlanFrame{Version: 1, Binding: binding,
		Head: prepared, Nonce: request.Nonce, Key: request.Key}, 4, true)
	testRelayMigrationVerifyHead(t, room, relayPreacceptPlanFrame{Version: 1, Binding: binding,
		Head: prepared, Nonce: request.Nonce, Key: request.Key}, 5, false)
	encoded, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if output := callStandaloneRelayMigrationWorker(t, room, "preaccept", encoded); !bytes.Equal(first, output) {
		t.Fatalf("standalone exact retry changed receipt: %s", output)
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
