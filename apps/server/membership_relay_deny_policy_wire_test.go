package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// Discovery uses the actual Manager dispatcher. Page requests use its actual
// parser and independently committed deny store. Only the bounded response
// writer below is a fixture since the shipping Manager keeps pages disabled.
const managerDenyPolicyWireFixture = `
import json
from pathlib import Path
import sys
import time
from unittest.mock import patch

sys.path.insert(0, sys.argv[1])
from pawtalk_manager import config, controller, relay_deny_policy, release

fixture = json.load(sys.stdin)
manager = controller.Controller(Path(sys.argv[2]))
manager.directory.mkdir(parents=True, exist_ok=True)
binding = fixture['binding']
secret = bytes.fromhex(fixture['key'])
wire = fixture['wire'].encode()
operation, request = controller._decode_relay_host_request(wire)
image, binary = 'sha256:' + 'a' * 64, 'b' * 64
key = bytes(reversed(range(32)))
floor = {'schema': 2, 'project': binding['project'], 'minimumProtocol': 2}
previous = fixture['previousGeneration']

with patch.object(controller, 'admin', return_value=True), patch.object(config, 'secure'), patch.object(
        release, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {image: 3}, 'windows': {binary: 3}}):
    config.save(manager.state_file, {'project': binding['project'], 'image': release.IMAGE + '@' + image,
                                     'windows': {'sha256': binary}})
    config.save(manager.directory / release.RELAY_PROVISIONED_FILE, {'schema': 1, 'project': binding['project']})
    if operation == 'deny-policy-capabilities':
        floor['authority'] = {'relayId': binding['relayId'], 'generation': binding['generation'],
                              'committed': fixture['head'], 'pending': None}
        config.save(manager.relay_recovery.path, floor)
        sys.stdout.buffer.write(manager.relay_recovery.handle_runtime_request(
            wire, binding, secret, time.monotonic() + 4))
    else:
        _, fields, _ = controller._verify_relay_deny_policy_request(
            operation, binding, request, secret, time.time_ns() // 1_000_000)
        if (operation != 'deny-policy-reset-page' or request['previousGeneration'] != previous
                or request['previousHead'] != fixture['previousHead'] or request['head'] != fixture['head']
                or request['workerNonce'] != fixture['workerNonce']):
            raise ValueError('unexpected fixture reset scope')
        floor['authority'] = {'relayId': binding['relayId'], 'generation': previous,
                              'committed': fixture['previousHead'], 'pending': None}
        store = relay_deny_policy.RelayDenyPolicy(manager.directory, binding['project'], binding['relayId'], key, max_rows=128)
        if not (manager.directory / release.RELAY_DENY_POLICY_MARKER).exists():
            config.save(manager.relay_recovery.path, floor)
            store.establish_verified(previous, fixture['previousHead'], fixture['rows'],
                                     relay_deny_policy.deny_policy_digest(fixture['rows']))
            floor['authority']['quarantined'] = True
            config.save(manager.relay_recovery.path, floor)
        snapshot = store.prepare_reset(previous, fixture['previousHead'], binding['generation'], fixture['head'],
                                       request['policyDigest'])
        rows = [row for row in snapshot['rows'] if row[0] > (request['afterProfileId'] or '')]
        page = rows[:16]
        cursor = page[-1][0] if len(rows) > 16 else None
        if fixture['mode'] == 'omit-tail' and cursor is None:
            page = page[:-1]
        if fixture['mode'] == 'wrong-order':
            page = list(reversed(page))
        if fixture['mode'] == 'wrong-cursor':
            cursor = 'f' * 64
        rows_json = json.dumps(page, separators=(',', ':'), ensure_ascii=True)
        mac = controller._relay_host_mac(secret, 'pawtalk-relay-host-deny-policy-reset-page-response-v1',
                                         (*fields, cursor or '', rows_json))
        print(json.dumps({'version': 1, 'rows': page, 'nextAfterProfileId': cursor, 'mac': mac}, separators=(',', ':')))
`

func testRelayDenyPolicyPlan() relayDenyPolicyResetPlan {
	binding := relayHostBinding{Project: "pawtalk-000000000001", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	return relayDenyPolicyResetPlan{
		Binding: binding, Previous: relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: strings.Repeat("d", 64)},
		PreviousHead: relayHostAuthorityHead{Revision: 7, Operation: strings.Repeat("e", 64), Digest: strings.Repeat("f", 64)},
		Head:         relayHostAuthorityHead{Revision: 1, Operation: strings.Repeat("1", 64), Digest: strings.Repeat("2", 64)},
		WorkerNonce:  strings.Repeat("3", 64),
	}
}

func testRelayDenyPolicyRows(t *testing.T, count int) ([][]any, string) {
	t.Helper()
	rows := make([][]any, 0, count)
	for i := 1; i <= count; i++ {
		rows = append(rows, []any{fmt.Sprintf("%064x", i), i%2 == 0, i, 1000 + i})
	}
	encoded, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(encoded)
	return rows, hex.EncodeToString(digest[:])
}

func pythonRelayDenyPolicy(t *testing.T, plan relayDenyPolicyResetPlan, secret [32]byte, rows [][]any, mode string) exchangeRelayDenyPolicy {
	t.Helper()
	executable, source := relayManagerPython(t)
	directory := t.TempDir()
	return func(ctx context.Context, wire []byte) ([]byte, error) {
		input, err := json.Marshal(map[string]any{
			"wire": string(wire), "binding": plan.Binding, "key": hex.EncodeToString(secret[:]), "rows": rows,
			"previousGeneration": plan.Previous.GenerationID, "previousHead": plan.PreviousHead,
			"head": plan.Head, "workerNonce": plan.WorkerNonce, "mode": mode,
		})
		if err != nil {
			return nil, err
		}
		child := exec.CommandContext(ctx, executable, "-B", "-I", "-c", managerDenyPolicyWireFixture, source, directory)
		child.Stdin = bytes.NewReader(input)
		result, err := child.Output()
		if failure, ok := err.(*exec.ExitError); ok {
			return nil, fmt.Errorf("Manager deny policy fixture: %w\n%s", err, failure.Stderr)
		}
		return bytes.TrimSpace(result), err
	}
}

func TestRelayDenyPolicyDiscoveryWithRealManager(t *testing.T) {
	plan := testRelayDenyPolicyPlan()
	secret := [32]byte{4, 5}
	exchange := pythonRelayDenyPolicy(t, plan, secret, nil, "")
	var first []byte
	err := verifyUnavailableRelayDenyPolicyBridge(t.Context(), plan.Binding, plan.Head, secret, time.Now,
		func(ctx context.Context, wire []byte) ([]byte, error) {
			response, err := exchange(ctx, wire)
			first = response
			return response, err
		})
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyUnavailableRelayDenyPolicyBridge(t.Context(), plan.Binding, plan.Head, secret, time.Now,
		func(context.Context, []byte) ([]byte, error) { return first, nil }); !errors.Is(err, errRelayDenyPolicyWire) {
		t.Fatalf("replayed discovery response was accepted: %v", err)
	}
}

func TestRelayDenyPolicyAvailableCapabilityRequiresExactProof(t *testing.T) {
	plan := testRelayDenyPolicyPlan()
	secret := [32]byte{4, 5}
	digest := strings.Repeat("d", 64)
	respond := func(mode string) exchangeRelayDenyPolicy {
		return func(_ context.Context, wire []byte) ([]byte, error) {
			var envelope struct {
				Operation string `json:"operation"`
				Request   struct {
					relayDenyPolicyRequest
					Head relayHostAuthorityHead `json:"head"`
				} `json:"request"`
			}
			if json.Unmarshal(wire, &envelope) != nil || envelope.Operation != relayDenyPolicyDiscovery ||
				envelope.Request.Head != plan.Head {
				return nil, errRelayDenyPolicyWire
			}
			fields := appendRelayDenyHead(envelope.Request.relayDenyPolicyRequest.fields(), plan.Head)
			mac, err := relayDenyPolicyMAC(secret, relayDenyPolicyDiscovery, "response", append(fields, "available", digest))
			if err != nil {
				return nil, err
			}
			if mode == "forged" {
				mac[0] ^= 0xff
			}
			response := map[string]any{"version": 1, "status": "available", "policyDigest": digest, "mac": hex.EncodeToString(mac)}
			if mode == "missing-digest" {
				delete(response, "policyDigest")
			}
			return json.Marshal(response)
		}
	}
	result, err := queryRelayDenyPolicyCapability(t.Context(), plan.Binding, plan.Head, secret, time.Now, respond("valid"))
	if err != nil || !result.Available || result.PolicyDigest != digest {
		t.Fatalf("valid v3 capability refused: %+v %v", result, err)
	}
	for _, mode := range []string{"forged", "missing-digest"} {
		if result, err := queryRelayDenyPolicyCapability(t.Context(), plan.Binding, plan.Head, secret, time.Now,
			respond(mode)); !errors.Is(err, errRelayDenyPolicyWire) || result.Available {
			t.Fatalf("accepted %s v3 capability: %+v %v", mode, result, err)
		}
	}
	if err := verifyUnavailableRelayDenyPolicyBridge(t.Context(), plan.Binding, plan.Head, secret, time.Now,
		respond("valid")); !errors.Is(err, errRelayDenyPolicyWire) {
		t.Fatalf("legacy caller accepted v3 availability: %v", err)
	}
}

func TestRelayDenyPolicyTransitionRequiresExactStatusAndMAC(t *testing.T) {
	plan := testRelayDenyPolicyPlan()
	secret := [32]byte{4, 5}
	successor := relayHostAuthorityHead{Revision: plan.Head.Revision + 1,
		Operation: strings.Repeat("4", 64), Digest: strings.Repeat("5", 64)}
	digest := strings.Repeat("6", 64)
	change := &relayDenyPolicyChange{ProfileID: strings.Repeat("7", 64), ExpectedRevision: 0,
		Banned: true, ChangedAtMS: time.Now().UnixMilli()}
	for _, action := range []string{relayHostPrepare, relayHostFinalize} {
		for _, mode := range []string{"valid", "wrong-status", "forged"} {
			t.Run(action+"/"+mode, func(t *testing.T) {
				exchange := func(_ context.Context, wire []byte) ([]byte, error) {
					var envelope struct {
						Operation string                           `json:"operation"`
						Request   relayDenyPolicyTransitionRequest `json:"request"`
					}
					if json.Unmarshal(wire, &envelope) != nil || envelope.Operation != relayDenyPolicyTransition ||
						envelope.Request.Action != action || envelope.Request.Predecessor != plan.Head ||
						envelope.Request.Successor != successor {
						return nil, errRelayDenyPolicyWire
					}
					fields := append(envelope.Request.relayDenyPolicyRequest.fields(), digest, action)
					fields = appendRelayDenyHead(fields, plan.Head)
					fields = appendRelayDenyHead(fields, successor)
					changeFields, err := change.fields()
					if err != nil {
						return nil, err
					}
					fields = append(fields, changeFields...)
					status := "prepared"
					if action == relayHostFinalize {
						status = "finalized"
					}
					mac, err := relayDenyPolicyMAC(secret, relayDenyPolicyTransition, "response", append(fields, status))
					if err != nil {
						return nil, err
					}
					if mode == "wrong-status" {
						status = "available"
					} else if mode == "forged" {
						mac[0] ^= 0xff
					}
					return json.Marshal(map[string]any{"version": 1, "status": status, "mac": hex.EncodeToString(mac)})
				}
				err := queryRelayDenyPolicyTransition(t.Context(), plan.Binding, action, plan.Head,
					successor, digest, change, secret, time.Now, exchange)
				if mode == "valid" && err != nil || mode != "valid" && !errors.Is(err, errRelayDenyPolicyWire) {
					t.Fatalf("%s result: %v", mode, err)
				}
			})
		}
	}
}

func TestRelayDenyPolicyProjectionWithPythonManagerStore(t *testing.T) {
	for _, count := range []int{0, 16, 19, 32} {
		t.Run(fmt.Sprintf("%d-rows", count), func(t *testing.T) {
			plan := testRelayDenyPolicyPlan()
			rows, digest := testRelayDenyPolicyRows(t, count)
			plan.PolicyDigest = digest
			secret := [32]byte{4, 5}
			exchange := pythonRelayDenyPolicy(t, plan, secret, rows, "")
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			var pages int
			result, err := readRelayDenyPolicyProjection(ctx, plan, secret, max(1, count), time.Now,
				func(ctx context.Context, body []byte) ([]byte, error) {
					pages++
					return exchange(ctx, body)
				})
			if err != nil {
				t.Fatal(err)
			}
			if result.plan != plan || len(result.rows) != count || pages != max(1, (count+15)/16) {
				t.Fatalf("incorrect projection: plan match=%v, rows=%d, pages=%d", result.plan == plan, len(result.rows), pages)
			}
			for i, row := range result.rows {
				n := i + 1
				want := relayDenyPolicyRow{ProfileID: fmt.Sprintf("%064x", n), Banned: n%2 == 0,
					Revision: int64(n), ChangedAtMS: int64(1000 + n)}
				if row != want {
					t.Fatalf("row %d does not match the Manager projection", n)
				}
			}
		})
	}
}

func TestRelayDenyPolicyProjectionRejectsIncompleteOrMismatchedPages(t *testing.T) {
	for _, name := range []string{"omit-tail", "wrong-order", "wrong-cursor", "row-limit", "replayed-page"} {
		t.Run(name, func(t *testing.T) {
			plan := testRelayDenyPolicyPlan()
			rows, digest := testRelayDenyPolicyRows(t, 19)
			plan.PolicyDigest = digest
			secret := [32]byte{4, 5}
			exchange := pythonRelayDenyPolicy(t, plan, secret, rows, name)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			var earlier []byte
			limit := 19
			if name == "row-limit" {
				limit = 18
			}
			result, err := readRelayDenyPolicyProjection(ctx, plan, secret, limit, time.Now,
				func(ctx context.Context, body []byte) ([]byte, error) {
					if name == "replayed-page" && earlier != nil {
						return earlier, nil
					}
					response, err := exchange(ctx, body)
					earlier = response
					return response, err
				})
			if !errors.Is(err, errRelayDenyPolicyWire) || result.rows != nil {
				t.Fatalf("unverified partial projection escaped: %v", err)
			}
		})
	}
}

func TestRelayDenyPolicyProjectionRejectsUnboundResetAndMissingPage(t *testing.T) {
	plan := testRelayDenyPolicyPlan()
	_, plan.PolicyDigest = testRelayDenyPolicyRows(t, 0)
	secret := [32]byte{4, 5}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for _, change := range []func(*relayDenyPolicyResetPlan){
		func(plan *relayDenyPolicyResetPlan) { plan.Previous.RelayID = strings.Repeat("0", 64) },
		func(plan *relayDenyPolicyResetPlan) { plan.Previous.GenerationID = plan.Binding.Generation },
		func(plan *relayDenyPolicyResetPlan) { plan.Head.Revision = 2 },
		func(plan *relayDenyPolicyResetPlan) { plan.Head.Operation = plan.PreviousHead.Operation },
		func(plan *relayDenyPolicyResetPlan) { plan.PolicyDigest = "" },
		func(plan *relayDenyPolicyResetPlan) { plan.WorkerNonce = "" },
	} {
		changed := plan
		change(&changed)
		if result, err := readRelayDenyPolicyProjection(ctx, changed, secret, 10, time.Now,
			func(context.Context, []byte) ([]byte, error) {
				t.Fatal("invalid reset reached the transport")
				return nil, nil
			}); !errors.Is(err, errRelayDenyPolicyWire) || result.rows != nil {
			t.Fatalf("accepted an unbound reset: %v", err)
		}
	}
	result, err := readRelayDenyPolicyProjection(ctx, plan, secret, 10, time.Now,
		func(context.Context, []byte) ([]byte, error) { return []byte(`{"denied":true}`), nil })
	if !errors.Is(err, errRelayDenyPolicyWire) || result.rows != nil {
		t.Fatalf("Manager denial was treated as a verified empty projection: %v", err)
	}
}

func TestRelayDenyPolicyRejectsAmbiguousResponseShapes(t *testing.T) {
	for _, raw := range []string{
		`{"version":1,"version":1,"status":"unavailable","mac":"x"}`,
		`{"version":1,"Status":"unavailable","mac":"x"}`,
		`{"version":1,"status":"unavailable","mac":"x"}{}`,
		`{"version":1,"status":"unavailable","mac":"x","extra":0}`,
		strings.Repeat(" ", relayResetWorkerLimit) + `{"version":1,"status":"unavailable","mac":"x"}`,
		"{\"version\":1,\"status\":\"\xff\",\"mac\":\"x\"}",
	} {
		if _, err := decodeRelayDenyPolicyObject([]byte(raw), "version", "status", "mac"); !errors.Is(err, errRelayDenyPolicyWire) {
			t.Fatal("accepted ambiguous or unbounded response")
		}
	}
	profile := strings.Repeat("4", 64)
	for _, row := range []string{
		fmt.Sprintf(`[["%s",null,1,1]]`, profile), fmt.Sprintf(`[["%s",true,0,1]]`, profile),
		fmt.Sprintf(`[["%s",true,1,9007199254740992]]`, profile), fmt.Sprintf(`[["%s",false,1,1,0]]`, profile),
	} {
		if _, _, err := decodeRelayDenyPolicyRows([]byte(row), ""); !errors.Is(err, errRelayDenyPolicyWire) {
			t.Fatal("accepted invalid policy row")
		}
	}
}
