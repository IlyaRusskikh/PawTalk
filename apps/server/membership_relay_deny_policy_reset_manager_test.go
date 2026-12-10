package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Only the installed artifact and stopped OS fence are synthetic. The page
// source, authorization checks and response signer are the Manager's actual
// isolated-worker handler. Go sends the existing authenticated worker receipt
// before the regular paged verifier receives any protected rows.
const managerDenyPolicyResetWorkerFixture = `
import hashlib
from contextlib import nullcontext
import json
from pathlib import Path
import sys
import time
from unittest.mock import patch

sys.path.insert(0, sys.argv[1])
from pawtalk_manager import config, controller, relay_deny_policy, relay_deny_policy_commit, relay_deny_policy_reset, release

flow = None
commit_replies = 0

def read_frame():
    raw = sys.stdin.buffer.readline(4097)
    if not raw:
        return None
    if len(raw) >= 4097 or not raw.endswith(b'\n'):
        raise ValueError('invalid test worker frame')
    frame = release.loads(raw)
    if flow == 'bad-seeded' and frame.get('operation') == 'seeded':
        frame['mac'] = '0' * 64
    if flow == 'bool-commit-head' and frame.get('operation') == 'deny-policy-reset-commit':
        frame['request']['head']['revision'] = True
    return frame

def write_frame(frame):
    global commit_replies
    if set(frame) == {'version', 'mac'}:
        commit_replies += 1
        if flow == 'drop-final' and commit_replies == 2:
            return
        if flow == 'bad-commit-mac' and commit_replies == 1:
            frame = dict(frame, mac='0' * 64)
    body = json.dumps(frame, separators=(',', ':')).encode()
    sys.stdout.buffer.write(body + b'\n')
    sys.stdout.buffer.flush()

fixture = read_frame()
flow = fixture['flow']
manager = controller.Controller(Path(sys.argv[2]))
manager.directory.mkdir(parents=True, exist_ok=True)
binding = fixture['binding']
relay_id = binding['relayId']
project = binding['project']
previous = fixture['previousGeneration']
image, archive = 'sha256:' + 'a' * 64, 'b' * 64
key = bytes(reversed(range(32)))
floor = {'schema': 2, 'project': project, 'minimumProtocol': 3}
policy_digest = fixture['policyDigest']

with patch.object(controller, 'admin', return_value=True), patch.object(config, 'secure'), patch.object(
        release, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {image: 3}, 'windows': {archive: 3}}):
    installed = {'project': project, 'volume': project, 'image': release.IMAGE + '@' + image,
                 'windows': {'sha256': archive}}
    config.save(manager.state_file, installed)
    config.save(manager.directory / release.RELAY_PROVISIONED_FILE, {'schema': 1, 'project': project})
    floor['authority'] = {'relayId': relay_id, 'generation': previous, 'committed': fixture['previousHead'], 'pending': None}
    config.save(manager.relay_recovery.path, floor)
    # Production bootstrap already retained this protected key before reset.
    # Keep the isolated worker fixture equivalent for post-reset runtime proof.
    config.atomic(manager.directory / 'relay-deny-policy-key-v1', key.hex().encode('ascii'))
    policy = relay_deny_policy.RelayDenyPolicy(manager.directory, project, relay_id, key, max_rows=128)
    policy.establish_verified(previous, fixture['previousHead'], fixture['rows'], policy_digest)
    floor['authority']['quarantined'] = True
    config.save(manager.relay_recovery.path, floor)
    policy.prepare_reset(previous, fixture['previousHead'], binding['generation'], fixture['head'], policy_digest)
    floor['authority']['reset'] = {'relayId': relay_id, 'generation': binding['generation'],
                                  'head': fixture['head'], 'phase': fixture['phase']}
    config.save(manager.relay_recovery.path, floor)
    operation = {'schema': 1, 'project': project, 'image': installed['image'], 'volume': project,
                 'previousRelayId': relay_id, 'previousGeneration': previous, 'relayId': relay_id,
                 'generation': binding['generation'], 'head': fixture['head'], 'resume': False}
    if sys.platform == 'win32':
        operation['windowsConsent'] = {'proposal': 'c' * 64, 'witness': {
            'fence': {'volumeSerial': 'e'}, 'room': {'fileIndex': 'f'}, 'server': 'd' * 64,
            'installed': hashlib.sha256(manager.state_file.read_bytes()).hexdigest(),
        }}
    config.save(manager.relay_reset_journal, operation)
    plan = relay_deny_policy_reset.RelayDenyPolicyResetPlan(
        previous, fixture['previousHead'], fixture['head'], policy_digest, fixture['workerNonce'],
        retirement_digest=fixture.get('retirementDigest'))
    try:
        handler = relay_deny_policy_reset.serve_relay_deny_policy_reset_pages if flow == 'pages' else (
            relay_deny_policy_commit.drive_relay_deny_policy_reset)
        fault = patch.object(policy, 'reconcile_committed', side_effect=OSError('fixture interruption')) if (
            flow == 'fail-policy-publish') else nullcontext()
        with fault:
            handler(
                manager, policy, binding, plan, bytes.fromhex(fixture['key']), read_frame, write_frame,
                deadline=time.monotonic() + 8, require_live=lambda: None, verify_isolation=lambda: None)
    except relay_deny_policy_reset.RelayDenyPolicyResetDenied:
        write_frame({'denied': True})
        sys.exit(72)
`

func TestRelayDenyPolicyProjectionFromActualIsolatedManagerWorker(t *testing.T) {
	for _, count := range []int{0, 19, 32} {
		t.Run(fmt.Sprintf("%d-rows", count), func(t *testing.T) {
			plan := testRelayDenyPolicyPlan()
			rows, digest := testRelayDenyPolicyRows(t, count)
			plan.PolicyDigest = digest
			secret := [32]byte{4, 5}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			wire, wait := openManagerDenyPolicyResetWorker(t, ctx, plan, secret, rows, "issued")
			defer wait()
			ready, err := wire.read(ctx)
			if err != nil || !bytes.Equal(ready, []byte(`{"ready":true}`)) {
				t.Fatalf("issued Manager worker did not authenticate readiness: %q, %v", ready, err)
			}
			result, err := readRelayDenyPolicyProjection(ctx, plan, secret, max(1, count), time.Now,
				func(ctx context.Context, payload []byte) ([]byte, error) {
					var frame relayResetWorkerFrame
					if err := json.Unmarshal(payload, &frame); err != nil {
						return nil, err
					}
					if err := wire.write(ctx, frame); err != nil {
						return nil, err
					}
					return wire.read(ctx)
				})
			if err != nil || result.plan != plan || len(result.rows) != count {
				t.Fatalf("Go rejected the actual Manager page producer: rows=%d, %v", len(result.rows), err)
			}
			for i, row := range result.rows {
				n := i + 1
				want := relayDenyPolicyRow{ProfileID: fmt.Sprintf("%064x", n), Banned: n%2 == 0,
					Revision: int64(n), ChangedAtMS: int64(1000 + n)}
				if row != want {
					t.Fatalf("Manager projection changed at row %d", n)
				}
			}
		})
	}
}

func TestRelayDenyPolicyActualManagerWorkerDeniesUnissuedPermit(t *testing.T) {
	plan := testRelayDenyPolicyPlan()
	rows, digest := testRelayDenyPolicyRows(t, 19)
	plan.PolicyDigest = digest
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	wire, wait := openManagerDenyPolicyResetWorker(t, ctx, plan, [32]byte{4, 5}, rows, "ready")
	defer wait()
	reply, err := wire.read(ctx)
	if err != nil || !bytes.Equal(reply, []byte(`{"denied":true}`)) {
		t.Fatalf("unissued permit did not produce the expected typed denial: %q, %v", reply, err)
	}
}

func openManagerDenyPolicyResetWorker(t *testing.T, ctx context.Context, plan relayDenyPolicyResetPlan, secret [32]byte,
	rows [][]any, phase string,
) (*relayResetWorkerPipe, func()) {
	t.Helper()
	wire, config, _, wait := startManagerDenyPolicyResetWorker(t, ctx, plan, secret, rows, phase, "pages")
	if err := wire.receipt(ctx, config, secret, "isolated"); err != nil {
		_ = wait()
		t.Fatal(err)
	}
	return wire, func() {
		if err := wait(); err != nil && (phase == "issued" || !errors.Is(err, errManagerDenyPolicyWorkerDenied)) {
			t.Error(err)
		}
	}
}

var errManagerDenyPolicyWorkerDenied = errors.New("Manager reset worker denied the permit")

func startManagerDenyPolicyResetWorker(t *testing.T, ctx context.Context, plan relayDenyPolicyResetPlan, secret [32]byte,
	rows [][]any, phase, flow string,
) (*relayResetWorkerPipe, relayResetWorkerInput, string, func() error) {
	t.Helper()
	executable, source := relayManagerPython(t)
	root := t.TempDir()
	child := exec.CommandContext(ctx, executable, "-B", "-I", "-c", managerDenyPolicyResetWorkerFixture, source, root)
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	child.Stderr = &stderr
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	wait := func() error {
		_ = input.Close()
		if err := child.Wait(); err != nil {
			if rejected, ok := err.(*exec.ExitError); ok && rejected.ExitCode() == 72 {
				return errManagerDenyPolicyWorkerDenied
			}
			return fmt.Errorf("Manager reset worker failed: %w\n%s", err, stderr.String())
		}
		return nil
	}
	wire := &relayResetWorkerPipe{input: bufio.NewReaderSize(output, relayResetWorkerLimit), output: input}
	config := relayResetWorkerInput{Binding: plan.Binding, PreviousRelayID: plan.Previous.RelayID,
		PreviousGeneration: plan.Previous.GenerationID, Head: plan.Head, Nonce: plan.WorkerNonce,
		DenyPolicy: &relayResetWorkerDenyPolicy{Protocol: relayResetDenyPolicyProtocol,
			PreviousHead: plan.PreviousHead, PolicyDigest: plan.PolicyDigest}}
	if runtime.GOOS == "windows" {
		config.RetirementDigest = strings.Repeat("4", 64)
	}
	setup := map[string]any{
		"binding": plan.Binding, "head": plan.Head, "previousGeneration": plan.Previous.GenerationID,
		"previousHead": plan.PreviousHead, "rows": rows, "policyDigest": plan.PolicyDigest,
		"workerNonce": plan.WorkerNonce, "key": hex.EncodeToString(secret[:]), "phase": phase, "flow": flow,
	}
	if config.RetirementDigest != "" {
		setup["retirementDigest"] = config.RetirementDigest
	}
	if err := json.NewEncoder(input).Encode(setup); err != nil {
		_ = wait()
		t.Fatal(err)
	}
	return wire, config, root, wait
}
