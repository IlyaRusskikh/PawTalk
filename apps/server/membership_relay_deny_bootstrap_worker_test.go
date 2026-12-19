package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayDenyBootstrapWorkerVerifiedExport(t *testing.T) {
	t.Setenv("PAWTALK_MANAGED_STDIN", "true")
	closedStdin, closeStdin, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = closeStdin.Close()
	previousStdin := os.Stdin
	os.Stdin = closedStdin
	defer func() { os.Stdin = previousStdin; _ = closedStdin.Close() }()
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
	if err := relaypolicy.EnsureProfileBanSchema(t.Context(), tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	head := testRelayAuthorityGenesis(t, &relaySessionTestFixture{store: store}, authority)
	tx, err = store.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	profile := strings.Repeat("d", 64)
	if _, err := tx.ExecContext(t.Context(), `INSERT INTO relay_admission_profile_bans
		(profile_id,banned,revision,changed_at_ms) VALUES (?,1,1,1000)`, profile); err != nil {
		t.Fatal(err)
	}
	digest, err := authority.authorityDigest(t.Context(), tx)
	if err != nil {
		t.Fatal(err)
	}
	head = relayHostAuthorityHead{Revision: 2, Operation: strings.Repeat("e", 64), Digest: digest}
	if _, err := tx.ExecContext(t.Context(), `UPDATE relay_server_authority SET revision=?,operation=?,digest=? WHERE id=1`,
		head.Revision, head.Operation, head.Digest); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := store.db.Close(); err != nil {
		t.Fatal(err)
	}
	if release, err := pinRelayDenyBootstrapSource(room, filepath.Join(room, membershipDatabaseFile)); err != nil {
		t.Fatalf("cannot pin stopped bootstrap source: %v", err)
	} else {
		release()
	}
	var key [32]byte
	key[0] = 7
	request := relayDenyBootstrapFrame{Version: 1, Binding: binding, Head: head,
		Nonce: strings.Repeat("f", 64), Key: hex.EncodeToString(key[:])}
	fields := []string{"pawtalk-relay-deny-policy-bootstrap-request-v1", binding.Project, binding.RelayID,
		binding.Generation, binding.RuntimeID, request.Nonce, "1", "2", head.Operation, head.Digest}
	mac, err := relayHostMAC(key, fields...)
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(mac)
	call := func(request relayDenyBootstrapFrame) ([]byte, error) {
		input, err := json.Marshal(struct {
			Version int                    `json:"version"`
			Binding relayHostBinding       `json:"binding"`
			Head    relayHostAuthorityHead `json:"head"`
			Nonce   string                 `json:"nonce"`
			Key     string                 `json:"key"`
			MAC     string                 `json:"mac"`
		}{request.Version, request.Binding, request.Head, request.Nonce, request.Key, request.MAC})
		if err != nil {
			return nil, err
		}
		var output bytes.Buffer
		err = runStandaloneRelayDenyBootstrapWorkerIO(room, bytes.NewReader(append(input, '\n')), &output)
		return output.Bytes(), err
	}
	output, err := call(request)
	if err != nil {
		t.Fatal(err)
	}
	var response relayDenyBootstrapFrame
	if err := json.Unmarshal(output, &response); err != nil {
		t.Fatal(err)
	}
	wantRows := []relayDenyPolicyRow{{ProfileID: profile, Banned: true, Revision: 1, ChangedAtMS: 1000}}
	wantDigest, err := relayDenyPolicyRowsDigest(wantRows, relayStartupMaxAuthorityRows)
	if err != nil || response.Digest != wantDigest || len(response.Rows) != 1 ||
		response.Rows[0][0] != profile || response.Rows[0][1] != true {
		t.Fatalf("wrong verified projection: %s (%v)", output, err)
	}
	proof, _ := hex.DecodeString(response.MAC)
	want, err := relayHostMAC(key, append([]string{"pawtalk-relay-deny-policy-bootstrap-response-v1"},
		append(fields[1:], wantDigest)...)...)
	if err != nil || !bytes.Equal(proof, want) {
		t.Fatal("response proof does not bind the exact current authority and rows")
	}
	for _, schema := range []int{protectedDataSchemaVersion, protectedStandaloneSchemaVersion} {
		writer, err := openExistingMembershipDatabase(filepath.Join(room, membershipDatabaseFile), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.ExecContext(t.Context(), fmt.Sprintf("PRAGMA user_version=%d", schema)); err != nil {
			t.Fatal(err)
		}
		_ = writer.Close()
		if output, err := call(request); err != nil || len(output) == 0 {
			t.Fatalf("protected schema %d export failed: %v", schema, err)
		}
	}
	writer, err := openExistingMembershipDatabase(filepath.Join(room, membershipDatabaseFile), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.ExecContext(t.Context(), fmt.Sprintf("PRAGMA user_version=%d", membershipSchemaVersion)); err != nil {
		t.Fatal(err)
	}
	_ = writer.Close()
	request.Head.Revision--
	if output, err := call(request); err == nil || len(output) != 0 {
		t.Fatal("accepted stale authority head")
	}
	request.Head = head
	request.MAC = strings.Repeat("0", 64)
	if output, err := call(request); err == nil || len(output) != 0 {
		t.Fatal("accepted forged bootstrap request")
	}
	legacy, err := openMembershipStore(filepath.Join(room, membershipDatabaseFile))
	if err != nil {
		t.Fatal(err)
	}
	tx, err = legacy.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(t.Context(), `DROP TABLE relay_admission_profile_bans`); err != nil {
		t.Fatal(err)
	}
	legacyAuthority := startupRelayAuthority(legacy, binding)
	legacyDigest, err := legacyAuthority.authorityDigest(t.Context(), tx)
	if err != nil {
		t.Fatal(err)
	}
	request.Head = relayHostAuthorityHead{Revision: 3, Operation: strings.Repeat("1", 64), Digest: legacyDigest}
	if _, err := tx.ExecContext(t.Context(), `UPDATE relay_server_authority SET revision=?,operation=?,digest=? WHERE id=1`,
		request.Head.Revision, request.Head.Operation, request.Head.Digest); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := legacy.db.Close(); err != nil {
		t.Fatal(err)
	}
	fields[7], fields[8], fields[9] = "3", request.Head.Operation, request.Head.Digest
	mac, err = relayHostMAC(key, fields...)
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(mac)
	output, err = call(request)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(output, &response); err != nil || len(response.Rows) != 0 {
		t.Fatalf("legacy empty ban table projection failed: %s (%v)", output, err)
	}
	if _, err := os.Stat(filepath.Join(room, "relay-payload-v1")); err == nil {
		t.Fatal("bootstrap created payload state")
	}
}

func TestRelayDenyBootstrapWorkerRejectsExtraFrame(t *testing.T) {
	var output bytes.Buffer
	if err := runRelayDenyBootstrapWorker(context.Background(), t.TempDir(),
		strings.NewReader("{}\n{}\n"), &output); err == nil || output.Len() != 0 {
		t.Fatal("accepted multiple input frames")
	}
}
