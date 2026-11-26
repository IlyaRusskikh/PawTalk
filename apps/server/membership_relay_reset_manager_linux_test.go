package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayResetWorkerManagerScript = `
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, sys.argv[1])
from pawtalk_manager import controller, release
from pawtalk_manager.config import save

fixture = json.load(sys.stdin)
manager = controller.Controller(Path(sys.argv[2]))
authority = manager.relay_recovery
manager.directory.mkdir(parents=True)
image = 'sha256:' + 'a' * 64
base = fixture['input']
scope = base['binding']
save(manager.state_file, {'project': scope['project'], 'image': release.IMAGE + '@' + image})

def drive(config):
    env = dict(os.environ, PAWTALK_DATA_DIR=fixture['room'], PAWTALK_TEST_RELAY_RESET_WORKER='1')
    child = subprocess.Popen([fixture['executable'], '-test.run=^TestRelayResetWorkerManagerChild$', '-test.paniconexit0=false'],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
    try:
        def send(frame):
            child.stdin.write(json.dumps(frame, separators=(',', ':')).encode('ascii') + b'\n')
            child.stdin.flush()

        def receive():
            raw = child.stdout.readline(4097)
            if not raw:
                return None
            if len(raw) > 4096 or not raw.endswith(b'\n'):
                raise ValueError('Invalid local reset frame')
            return json.loads(raw)

        send(config)
        options = {'restore_operation': config['restoreOperation']} if 'restoreOperation' in config else {}
        authority.drive_reset_worker(config['binding'], config['previousRelayId'], config['previousGeneration'],
                                     config['head'], bytes.fromhex(config['key']), config['nonce'], receive, send, **options)
        child.stdin.close()
        if child.wait(timeout=5) != 0:
            raise RuntimeError('Reset worker did not exit cleanly')
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)
        child.stdout.close()
        child.stdin.close()

with patch.object(controller, 'admin', return_value=True), patch.object(
        release, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {image: 2}, 'windows': {}}):
    with controller.lock(authority.lock_file, timeout=5):
        installed = authority._unused_installation_locked()
        authority._provision_locked(installed, base['previousGeneration'], 2, fixture['previousHead'],
                                    relay_id=base['previousRelayId'])
        authority._quarantine_restore_locked()
    with authority.reset_runtime_lease():
        drive(base)
    with authority.reset_runtime_lease():
        drive(dict(base, binding=dict(scope, runtimeId='e' * 32), key='f' * 64, nonce='a' * 64))
    final = authority.snapshot(scope['project'], scope['generation'])
    if final != dict(relayId=scope['relayId'], generation=scope['generation'], committed=base['head'], pending=None):
        raise RuntimeError('Manager did not finalize the exact reset')
print('reset and replay matched')
`

func TestRelayResetWorkerManagerChild(t *testing.T) {
	if os.Getenv("PAWTALK_TEST_RELAY_RESET_WORKER") != "1" {
		t.Skip("helper process for the local reset fixture")
	}
	if err := standalone([]string{"relay-reset-worker"}); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

func TestRelayResetWorkerWithRealManager(t *testing.T) {
	t.Run("exact predecessor", func(t *testing.T) { testRelayResetWorkerWithRealManager(t, false) })
	t.Run("restored older generation", func(t *testing.T) { testRelayResetWorkerWithRealManager(t, true) })
}

func testRelayResetWorkerWithRealManager(t *testing.T, restored bool) {
	t.Helper()
	python, source := relayManagerPython(t)
	data := t.TempDir()
	manager := t.TempDir()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	previous := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("1", 64), GenerationID: strings.Repeat("2", 64)}
	binding := relayHostBinding{Project: "pawtalk-123456789abc", RelayID: strings.Repeat("3", 64),
		Generation: strings.Repeat("4", 64), RuntimeID: strings.Repeat("5", 32)}
	operation := strings.Repeat("6", 64)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
	defer cancel()
	store, err := openMembershipStore(filepath.Join(data, membershipDatabaseFile))
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	community := bootstrapTestServer(t, store, newTestMemberSigner(1))
	fixture := &relaySessionTestFixture{store: store, scope: previous, now: time.Now()}
	old := relayAuthorityDatabase{db: store.db, scope: previous, maxRows: 64}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.EnsureSchema(ctx, tx); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	oldGenesis := testRelayAuthorityGenesis(t, fixture, old)
	issueRelayRosterTestGrant(t, fixture, "previous-generation-only", community.Access.ProfileID)
	lease, err := acquireRelayPayloadLease(data)
	if err != nil {
		t.Fatal(err)
	}
	directories, err := lease.openGeneration(previous)
	if err != nil {
		lease.close()
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directories.attachments, "opaque"), []byte("fixture ciphertext"), 0600); err != nil {
		lease.close()
		t.Fatal(err)
	}
	extra := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	if restored {
		if err := lease.close(); err != nil {
			t.Fatal(err)
		}
		lease, err = acquireRelayPayloadLease(data)
		if err != nil {
			t.Fatal(err)
		}
		dirs, err := lease.openGeneration(extra)
		if err != nil {
			lease.close()
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dirs.broker, "opaque"), []byte("older queued ciphertext"), 0600); err != nil {
			lease.close()
			t.Fatal(err)
		}
	}
	if err := lease.close(); err != nil {
		t.Fatal(err)
	}
	next := startupRelayAuthority(store, binding)
	target, err := planRelayGenesis(ctx, next.scope, operation)
	if err != nil {
		t.Fatal(err)
	}
	input := relayResetWorkerInput{Binding: binding, PreviousRelayID: previous.RelayID, PreviousGeneration: previous.GenerationID,
		Head: target, Nonce: strings.Repeat("7", 64), Key: strings.Repeat("8", 64)}
	if restored {
		hostPrior := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("c", 64), GenerationID: strings.Repeat("d", 64)}
		oldGenesis, err = planRelayGenesis(ctx, hostPrior, strings.Repeat("9", 64))
		if err != nil {
			t.Fatal(err)
		}
		input.PreviousRelayID, input.PreviousGeneration = hostPrior.RelayID, hostPrior.GenerationID
		input.RestoreOperation = strings.Repeat("a", 64)
	}
	request, err := json.Marshal(map[string]any{"input": input, "previousHead": oldGenesis,
		"room": data, "executable": executable})
	if err != nil {
		t.Fatal(err)
	}
	probe := exec.CommandContext(ctx, python, "-B", "-I", "-c", relayResetWorkerManagerScript, source, manager)
	probe.Stdin = bytes.NewReader(request)
	output, err := probe.CombinedOutput()
	if err != nil || strings.TrimSpace(string(output)) != "reset and replay matched" {
		t.Fatalf("real Manager/Server pipe reset: %v\n%s", err, output)
	}
	expectRelayAuthorityCurrent(t, fixture, next, target, nil)
	expectRelayAuthorityGrantCount(t, fixture, 0)
	dirName, err := relayPayloadScopeName(previous)
	if err != nil {
		t.Fatal(err)
	}
	retainedAttachment := filepath.Join(data, relayPayloadDirectory, dirName, "retired", "attachments", "opaque")
	if restored {
		nextName, err := relayPayloadScopeName(next.scope)
		if err != nil {
			t.Fatal(err)
		}
		extraName, err := relayPayloadScopeName(extra)
		if err != nil {
			t.Fatal(err)
		}
		retired := filepath.Join(data, relayRetiredPayloadPrefix+operation+"-"+nextName)
		retainedAttachment = filepath.Join(retired, dirName, "active", "attachments", "opaque")
		oldBroker, err := os.ReadFile(filepath.Join(retired, extraName, "active", "broker", "opaque"))
		if err != nil || string(oldBroker) != "older queued ciphertext" {
			t.Fatalf("separate archived generation was not isolated: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(data, relayPayloadDirectory)); !os.IsNotExist(err) {
			t.Fatalf("restored payload is still reachable by the active root: %v", err)
		}
	}
	retained, err := os.ReadFile(retainedAttachment)
	if err != nil || string(retained) != "fixture ciphertext" {
		t.Fatalf("isolated attachment did not survive: %v", err)
	}
	tx, err = store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	identity, err := store.sessionIdentity(ctx, tx, community.Token)
	if err != nil || identity.ProfileID != community.Access.ProfileID {
		t.Fatalf("reset changed Community session: %v", err)
	}
}
