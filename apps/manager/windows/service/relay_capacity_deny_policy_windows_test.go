//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func testWindowsRelayDenyPolicyFixture(t *testing.T) ([]byte, []byte, []byte, windowsRelaySchemaObservation, string) {
	t.Helper()
	project := "pawtalk-" + strings.Repeat("a", 12)
	relayID, generation := strings.Repeat("b", 64), strings.Repeat("c", 64)
	head := windowsRelaySchemaObservation{state: "ABSENT", revision: "1", operation: strings.Repeat("d", 64), digest: strings.Repeat("e", 64)}
	key := [32]byte{}
	for index := range key {
		key[index] = byte(index + 1)
	}
	rows := []any{[]any{strings.Repeat("f", 64), true, 1, 9007199254740991}}
	rowsJSON, _ := json.Marshal(rows)
	digest := sha256.Sum256(rowsJSON)
	activation := map[string]any{"schema": 1, "project": project, "relayId": relayID}
	activationJSON, _ := json.Marshal(activation)
	activationMAC, err := windowsRelayHostFrameMAC(key, windowsRelayCapacityDenyDomain+"-activation", []string{string(activationJSON)})
	if err != nil {
		t.Fatal(err)
	}
	marker, _ := json.Marshal(map[string]any{"state": activation, "mac": hex.EncodeToString(activationMAC)})
	marker = append(marker, '\n')
	state := map[string]any{"schema": 1, "project": project, "relayId": relayID, "generation": generation,
		"head": map[string]any{"revision": 1, "operation": head.operation, "digest": head.digest},
		"rows": rows, "pending": nil}
	stateJSON, _ := json.Marshal(state)
	mac, err := windowsRelayHostFrameMAC(key, windowsRelayCapacityDenyDomain, []string{string(stateJSON)})
	if err != nil {
		t.Fatal(err)
	}
	policy, _ := json.Marshal(map[string]any{"state": state, "mac": hex.EncodeToString(mac)})
	policy = append(policy, '\n')
	return []byte(hex.EncodeToString(key[:])), marker, policy, head, hex.EncodeToString(digest[:])
}

func TestWindowsRelayCapacityDenyPolicyAgreesWithPythonEstablishedStore(t *testing.T) {
	python, err := exec.LookPath("python")
	if err != nil {
		t.Skip("Python Manager fixture runner is unavailable")
	}
	script := `import json, tempfile
from pathlib import Path
from unittest.mock import patch
from pawtalk_manager import config, controller, relay_deny_policy
with tempfile.TemporaryDirectory() as root:
    project='pawtalk-'+'1'*12
    relay_id='2'*64
    generation='3'*64
    head={'revision':1,'operation':'4'*64,'digest':'5'*64}
    rows=[['6'*64,True,1,9007199254740991]]
    key=bytes(range(32))
    policy=relay_deny_policy.RelayDenyPolicy(Path(root),project,relay_id,key,max_rows=100000)
    with patch.object(config,'secure'), patch.object(controller,'admin',return_value=True), patch.object(policy,'_require_confirmed_anchor'):
        policy.establish_verified(generation,head,rows,relay_deny_policy.deny_policy_digest(rows))
    print(json.dumps({'key':key.hex(), 'marker':policy._marker.read_text(),
        'policy':policy._path.read_text(), 'project':project,
        'relayId':relay_id, 'generation':generation,
        'head':head, 'digest':relay_deny_policy.deny_policy_digest(rows)}))
`
	command := exec.Command(python, "-c", script)
	command.Env = append(os.Environ(),
		"PYTHONPATH="+filepath.Join("..", "..", "linux"),
		"PYTHONDONTWRITEBYTECODE=1")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("Python established deny store failed: %v: %s", err, output)
	}
	var fixture struct {
		Key, Marker, Policy, Project, RelayID, Generation, Digest string
		Head                                                      struct {
			Revision          uint64
			Operation, Digest string
		}
	}
	if json.Unmarshal(output, &fixture) != nil {
		t.Fatalf("Python fixture format: %s", output)
	}
	head := windowsRelaySchemaObservation{state: "ABSENT", revision: "1", operation: fixture.Head.Operation,
		digest: fixture.Head.Digest}
	if err := verifyWindowsRelayCapacityDenyPolicySnapshot([]byte(fixture.Key), []byte(fixture.Marker),
		[]byte(fixture.Policy), fixture.Project, fixture.RelayID, fixture.Generation, head, fixture.Digest); err != nil {
		t.Fatalf("Go rejected Python established deny store: %v", err)
	}
}

func TestWindowsRelayCapacityDenyPolicySnapshot(t *testing.T) {
	key, marker, policy, head, digest := testWindowsRelayDenyPolicyFixture(t)
	project := "pawtalk-" + strings.Repeat("a", 12)
	relayID, generation := strings.Repeat("b", 64), strings.Repeat("c", 64)
	if err := verifyWindowsRelayCapacityDenyPolicySnapshot(key, marker, policy, project, relayID, generation, head, digest); err != nil {
		t.Fatal(err)
	}
	for name, changed := range map[string]func() ([]byte, []byte, []byte, windowsRelaySchemaObservation, string){
		"foreign generation": func() ([]byte, []byte, []byte, windowsRelaySchemaObservation, string) {
			return key, marker, policy, head, strings.Repeat("0", 64)
		},
		"rollback": func() ([]byte, []byte, []byte, windowsRelaySchemaObservation, string) {
			old := head
			old.revision = "2"
			return key, marker, policy, old, digest
		},
		"tampered marker": func() ([]byte, []byte, []byte, windowsRelaySchemaObservation, string) {
			bad := append([]byte(nil), marker...)
			bad[10] ^= 1
			return key, bad, policy, head, digest
		},
		"tampered policy": func() ([]byte, []byte, []byte, windowsRelaySchemaObservation, string) {
			bad := append([]byte(nil), policy...)
			bad[10] ^= 1
			return key, marker, bad, head, digest
		},
	} {
		t.Run(name, func(t *testing.T) {
			k, m, p, h, d := changed()
			if err := verifyWindowsRelayCapacityDenyPolicySnapshot(k, m, p, project, relayID, generation, h, d); err == nil {
				t.Fatal("accepted changed deny-policy evidence")
			}
		})
	}
}
