package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func testRelaySQLiteCheckpointGate(t *testing.T) (*relayAuthorityGate, *standaloneConsentFixtureHost, relaySQLiteCheckpointRequest, *os.Root) {
	t.Helper()
	fixture := newRelayRosterTestFixture(t)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 32}
	head := testRelayAuthorityGenesis(t, fixture, authority)
	_, _, secret, _ := relayHostObservationFixture()
	host := &standaloneConsentFixtureHost{t: t, secret: secret, confirmed: head}
	runtime := fixture.runtime(t, nil)
	const project = "pawtalk-012345abcdef"
	gate := &relayAuthorityGate{authority: authority, runtime: runtime, project: project, secret: secret,
		clock: func() time.Time { return fixture.now }, observe: host.observe}
	request := relaySQLiteCheckpointRequest{Binding: runtime.hostBinding(project), Head: head,
		OperationID: strings.Repeat("a", 32), StateBinding: strings.Repeat("b", 64)}
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	staging, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = staging.Close() })
	return gate, host, request, staging
}

func TestRelaySQLiteCheckpointStagesCurrentAuthorityAndBindsOperation(t *testing.T) {
	gate, _, request, staging := testRelaySQLiteCheckpointGate(t)
	ctx := t.Context()
	checkpoint, err := gate.produceSQLiteCheckpoint(ctx, staging, request)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := staging.Stat(request.OperationID)
		if err != nil || info.Mode().Perm() != 0700 {
			t.Fatalf("checkpoint directory is not private: %v, %v", info, err)
		}
	}
	if err := verifyRelaySQLiteCheckpoint(ctx, staging, request, checkpoint, gate.secret); err != nil {
		t.Fatal(err)
	}
	if _, err := gate.produceSQLiteCheckpoint(ctx, staging, request); !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing checkpoint path was reusable: %v", err)
	}
	path := filepath.Join(staging.Name(), request.OperationID, relaySQLiteCheckpointFile)
	copyDB, err := openMembershipReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	var revision int64
	err = copyDB.QueryRowContext(ctx, "SELECT revision FROM relay_server_authority").Scan(&revision)
	_ = copyDB.Close()
	if err != nil || revision != request.Head.Revision {
		t.Fatalf("checkpoint does not contain readable authority: revision %d, error %v", revision, err)
	}
	bad := checkpoint
	bad.Size++
	if err := verifyRelaySQLiteCheckpoint(ctx, staging, request, bad, gate.secret); !errors.Is(err, errRelaySQLiteCheckpointInvalid) {
		t.Fatalf("changed size metadata accepted: %v", err)
	}
	bad = checkpoint
	bad.StateBinding = strings.Repeat("c", 64)
	if err := verifyRelaySQLiteCheckpoint(ctx, staging, bad.relaySQLiteCheckpointRequest, bad, gate.secret); !errors.Is(err, errRelaySQLiteCheckpointInvalid) {
		t.Fatalf("changed installed binding accepted: %v", err)
	}
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = file.WriteAt([]byte{0}, 0)
	_ = file.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyRelaySQLiteCheckpoint(ctx, staging, request, checkpoint, gate.secret); !errors.Is(err, errRelaySQLiteCheckpointInvalid) {
		t.Fatalf("changed SQLite bytes accepted: %v", err)
	}
}

func TestRelaySQLiteCheckpointRejectsStaleHostAndNeverOpensExistingDirectory(t *testing.T) {
	gate, host, request, staging := testRelaySQLiteCheckpointGate(t)
	ctx := t.Context()
	head := host.confirmed
	host.confirmed.Revision++
	if _, err := gate.produceSQLiteCheckpoint(ctx, staging, request); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("mismatched independently held head accepted: %v", err)
	}
	host.confirmed = head
	wrong := request
	wrong.Binding.RuntimeID = strings.Repeat("7", 32)
	if _, err := gate.produceSQLiteCheckpoint(ctx, staging, wrong); !errors.Is(err, errRelaySQLiteCheckpointInvalid) {
		t.Fatalf("mismatched runtime accepted: %v", err)
	}
	if _, err := staging.Stat(request.OperationID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("denied checkpoint created staging data: %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := gate.produceSQLiteCheckpoint(cancelled, staging, request); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled checkpoint accepted: %v", err)
	}
	if err := staging.Mkdir(request.OperationID, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(request.OperationID, relaySQLiteCheckpointFile)
	if err := staging.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := gate.produceSQLiteCheckpoint(ctx, staging, request); !errors.Is(err, os.ErrExist) {
		t.Fatalf("preexisting empty target path accepted: %v", err)
	}
	info, err := staging.Stat(path)
	if err != nil || info.Size() != 0 {
		t.Fatalf("preexisting empty file changed: %v", err)
	}
}

func TestRelaySQLiteCheckpointRecomputesCopiedAuthorityBeyondStoredHead(t *testing.T) {
	gate, _, request, staging := testRelaySQLiteCheckpointGate(t)
	ctx := t.Context()
	if _, err := gate.produceSQLiteCheckpoint(ctx, staging, request); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(staging.Name(), request.OperationID, relaySQLiteCheckpointFile)
	copyDB, err := openExistingMembershipDatabase(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = copyDB.ExecContext(ctx, "UPDATE relay_policy_schema SET version = version + 1")
	_ = copyDB.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyRelaySQLiteCheckpointHead(ctx, path, gate.authority, request.Head); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("copied metadata still matched with a changed authority projection: %v", err)
	}
}

func TestRelaySQLiteCheckpointDiscardsStagedBytesAfterProofExpires(t *testing.T) {
	gate, _, request, staging := testRelaySQLiteCheckpointGate(t)
	initial := gate.clock()
	reads := 0
	gate.runtime.clock = func() time.Time {
		reads++
		if reads == 1 {
			return initial
		}
		return initial.Add(relayHostObservationMaxMillis * time.Millisecond)
	}
	if _, err := gate.produceSQLiteCheckpoint(t.Context(), staging, request); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("expired proof signed staged bytes: clock reads %d, error %v", reads, err)
	}
	if reads < 2 {
		t.Fatalf("test did not check proof expiry after staging: %d", reads)
	}
	if _, err := staging.Stat(request.OperationID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired checkpoint left an operation directory: %v", err)
	}
}
