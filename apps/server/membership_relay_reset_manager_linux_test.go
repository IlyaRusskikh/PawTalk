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
from contextlib import nullcontext, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, sys.argv[1])
from pawtalk_manager import cli, controller, release
from pawtalk_manager.config import save
from pawtalk_manager.controller import read_relay_reset_result
from pawtalk_manager.runtime import _canonical_relay_reset_bootstrap

fixture = json.load(sys.stdin)
manager = controller.Controller(Path(sys.argv[2]))
authority = manager.relay_recovery
manager.directory.mkdir(parents=True)
image = 'sha256:' + 'a' * 64
base = fixture['input']
scope = base['binding']
restore_operation = base.get('restoreOperation') if fixture.get('managed') else None
volume = scope['project'] + '-restore-123456789abc' if restore_operation else scope['project']
installed_state = dict(project=scope['project'], image=release.IMAGE + '@' + image,
                       volume=volume, identity='synthetic Community room')
if restore_operation:
    installed_state['relayRoomRestoreOperation'] = restore_operation
# Provision the original installation before introducing any restore evidence.
initial_installation = dict(installed_state, volume=scope['project'])
initial_installation.pop('relayRoomRestoreOperation', None)
save(manager.state_file, initial_installation)

def exchange_worker(config, manager_drive=None):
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

        send(_canonical_relay_reset_bootstrap(installed_state, config))
        if manager_drive is None:
            options = {'restore_operation': config['restoreOperation']} if 'restoreOperation' in config else {}
            authority.drive_reset_worker(config['binding'], config['previousRelayId'], config['previousGeneration'],
                                         config['head'], bytes.fromhex(config['key']), config['nonce'], receive, send, **options)
        else:
            manager_drive(receive, send)
        child.stdin.close()
        if child.wait(timeout=5) != 0:
            raise RuntimeError('Reset worker did not exit cleanly')
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)
        child.stdout.close()
        child.stdin.close()

class FixtureInterruption(RuntimeError):
    pass

class PrivateCompose:
    running = True
    plans = 0
    attempts = 0
    starts = 0
    restore_checks = 0

    def relay_reset_daemon(self):
        return nullcontext()

    def relay_reset_room(self, state, config):
        assert state == installed_state and config == {}
        return self.running

    def relay_reset_plan(self, state, relay_id, generation, operation):
        assert state == installed_state
        self.plans += 1
        return subprocess.run([fixture['executable'], '-test.run=^TestRelayResetWorkerManagerChild$', '-test.paniconexit0=false'],
                              input=json.dumps([relay_id, generation, operation]).encode('ascii'),
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, check=True,
                              env=dict(os.environ, PAWTALK_TEST_RELAY_RESET_WORKER='plan')).stdout

    def stop(self, state, config):
        assert state == installed_state and config == {} and self.running
        self.running = False

    def start(self, state, config):
        assert state == installed_state and config == {} and not self.running
        self.starts += 1
        self.running = True

    def healthy(self, state, config, identity):
        assert state == installed_state and config == {} and self.running and identity == installed_state['identity']

    def assert_no_reset_worker(self, state):
        assert state == installed_state

    def recover_relay_reset_worker(self, state, head):
        assert state == installed_state and head == self.saved['head']

    def verify_restored_volume(self, state, operation, **options):
        assert state == installed_state and restore_operation is not None and operation == restore_operation
        self.restore_checks += 1

    def run_relay_reset_worker(self, state, config, manager_drive):
        assert state == installed_state and not self.running
        self.attempts += 1
        journal = manager._read_relay_reset_operation()
        assert journal['generation'] == config['binding']['generation'] and journal['head'] == config['head']
        assert journal['relayId'] == config['binding']['relayId'] == scope['relayId']
        assert journal['previousRelayId'] == config['previousRelayId'] == base['previousRelayId']
        assert journal['previousGeneration'] == config['previousGeneration'] == base['previousGeneration']
        assert journal.get('restoreOperation') == config.get('restoreOperation') == restore_operation
        if self.attempts == 1:
            self.saved = journal
            raise FixtureInterruption('fixture stopped after the Manager wrote its generation')
        assert journal == self.saved
        exchange_worker(config, manager_drive)

def run_managed_reset():
    runtime = PrivateCompose()
    manager.runtime = runtime
    request = (base['previousRelayId'], base['previousGeneration'], scope['relayId'])
    with patch.object(manager, 'config', return_value={}):
        if restore_operation:
            runtime.running = False
            receipt = {'schema': 1, 'phase': 'complete', 'project': installed_state['project'],
                       'image': installed_state['image'], 'volume': installed_state['volume'],
                       'archiveSha256': 'b' * 64, 'previousRelayId': request[0],
                       'previousGeneration': request[1], 'restoreOperation': restore_operation}
            save(manager.relay_restore_receipt, receipt)
            with (patch.object(cli, 'Controller', return_value=manager),
                  patch.object(cli, 'admin', return_value=True),
                  redirect_stdout(StringIO())):
                assert cli.main(['--root', str(manager.root), '--lang', 'en', '--no-systemd', 'start']) == 0
            assert runtime.running and runtime.starts == 1 and runtime.plans == runtime.attempts == 0
            host = release.read_relay_recovery_floor(manager.directory)['authority']
            assert host['generation'] == request[1] and host['relayId'] == request[0] and host['quarantined'] is True
            assert json.loads(manager.relay_restore_receipt.read_bytes()) == receipt
            assert read_relay_reset_result(manager.directory) is None
        try:
            manager.reset_relay_authority(*request)
        except FixtureInterruption:
            pass
        else:
            raise RuntimeError('Fixture did not exercise an interrupted managed reset')
        saved = manager._read_relay_reset_operation()
        assert saved == dict(runtime.saved, resume=False) and runtime.running
        assert saved['generation'] not in (base['previousGeneration'], scope['generation'])
        assert read_relay_reset_result(manager.directory) is None
        manager.reset_relay_authority(*request)
    assert runtime.plans == 1 and runtime.attempts == 2 and runtime.running and not manager.relay_reset_journal.exists()
    final = authority.snapshot(scope['project'], saved['generation'])
    assert final == dict(relayId=scope['relayId'], generation=saved['generation'], committed=saved['head'], pending=None)
    result = read_relay_reset_result(manager.directory)
    assert result == dict(schema=1, project=scope['project'], relayId=scope['relayId'], generation=saved['generation'],
                          operationId=saved['head']['operation'], recordedAtMs=result['recordedAtMs'])
    if restore_operation:
        assert runtime.restore_checks >= 2
        assert json.loads(manager.relay_restore_receipt.read_bytes()) == dict(receipt, phase='consumed')
        assert manager.state()['relayRoomRestoreOperation'] == restore_operation
        assert manager.state() == installed_state
    print(json.dumps({'generation': saved['generation'], 'head': saved['head']}))

with patch.object(controller, 'admin', return_value=True), patch.object(
        release, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {image: 2}, 'windows': {}}):
    with controller.lock(authority.lock_file, timeout=5):
        installed = authority._unused_installation_locked()
        authority._provision_locked(installed, base['previousGeneration'], 2, fixture['previousHead'],
                                    relay_id=base['previousRelayId'])
        authority._quarantine_restore_locked()
        if restore_operation:
            save(manager.state_file, installed_state)
    if fixture.get('managed'):
        run_managed_reset()
    else:
        with authority.reset_runtime_lease():
            exchange_worker(base)
        with authority.reset_runtime_lease():
            exchange_worker(dict(base, binding=dict(scope, runtimeId='e' * 32), key='f' * 64, nonce='a' * 64))
        final = authority.snapshot(scope['project'], scope['generation'])
        if final != dict(relayId=scope['relayId'], generation=scope['generation'], committed=base['head'], pending=None):
            raise RuntimeError('Manager did not finalize the exact reset')
        print('reset and replay matched')
`

func TestRelayResetWorkerManagerChild(t *testing.T) {
	mode := os.Getenv("PAWTALK_TEST_RELAY_RESET_WORKER")
	if mode != "1" && mode != "plan" {
		t.Skip("helper process for the local reset fixture")
	}
	args := []string{"relay-reset-worker"}
	if mode == "plan" {
		var request []string
		if err := json.NewDecoder(os.Stdin).Decode(&request); err != nil || len(request) != 3 {
			_, _ = fmt.Fprintln(os.Stderr, "invalid fixture plan request")
			os.Exit(1)
		}
		args = append([]string{"relay-genesis-plan"}, request...)
	}
	if err := standalone(args); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

func TestRelayResetWorkerWithRealManager(t *testing.T) {
	t.Run("exact predecessor", func(t *testing.T) { testRelayResetWorkerWithRealManager(t, false, false) })
	t.Run("restored older generation", func(t *testing.T) { testRelayResetWorkerWithRealManager(t, true, false) })
	t.Run("managed minted generation and retry", func(t *testing.T) { testRelayResetWorkerWithRealManager(t, false, true) })
	t.Run("managed restored volume after Community start", func(t *testing.T) { testRelayResetWorkerWithRealManager(t, true, true) })
}

func testRelayResetWorkerWithRealManager(t *testing.T, restored, managed bool) {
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
		"room": data, "executable": executable, "managed": managed})
	if err != nil {
		t.Fatal(err)
	}
	probe := exec.CommandContext(ctx, python, "-B", "-I", "-c", relayResetWorkerManagerScript, source, manager)
	probe.Stdin = bytes.NewReader(request)
	output, err := probe.CombinedOutput()
	if err != nil {
		t.Fatalf("real Manager/Server pipe reset: %v\n%s", err, output)
	}
	if managed {
		var result struct {
			Generation string                 `json:"generation"`
			Head       relayHostAuthorityHead `json:"head"`
		}
		if err := json.Unmarshal(output, &result); err != nil || !validHexID(result.Generation, 64) ||
			result.Generation == binding.Generation || result.Generation == previous.GenerationID {
			t.Fatalf("managed reset did not report the Manager-minted generation: %v", err)
		}
		binding.Generation = result.Generation
		next = startupRelayAuthority(store, binding)
		target, err = planRelayGenesis(ctx, next.scope, result.Head.Operation)
		if err != nil || target != result.Head {
			t.Fatalf("Manager and Server did not use the same minted-generation plan: %v", err)
		}
	} else if strings.TrimSpace(string(output)) != "reset and replay matched" {
		t.Fatalf("unexpected direct Manager/Server pipe result: %s", output)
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
		retired := filepath.Join(data, relayRetiredPayloadPrefix+target.Operation+"-"+nextName)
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
