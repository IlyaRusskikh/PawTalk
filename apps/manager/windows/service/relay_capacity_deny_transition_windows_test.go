//go:build windows

package main

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func testWindowsRelayDenyTransitionRequest(t *testing.T, binding windowsRelayWorkerBinding,
	secret [32]byte, action string, change *windowsRelayDenyTransitionChange) []byte {
	t.Helper()
	now := time.Now().UnixMilli()
	request := windowsRelayDenyTransitionRequest{windowsRelayWorkerBinding: binding,
		Nonce: strings.Repeat("a", 64), Version: 1, IssuedAtMS: now - 50, ExpiresAtMS: now + 4900,
		Action: action, Predecessor: windowsRelayDenyTransitionHead{2, strings.Repeat("b", 64), strings.Repeat("c", 64)},
		Successor:    windowsRelayDenyTransitionHead{3, strings.Repeat("d", 64), strings.Repeat("e", 64)},
		PolicyDigest: strings.Repeat("f", 64), Change: change}
	changeFields, err := change.fields()
	if err != nil {
		t.Fatal(err)
	}
	fields := []string{binding.Project, binding.RelayID, binding.Generation, binding.RuntimeID,
		request.Nonce, "1", strconv.FormatInt(request.IssuedAtMS, 10), strconv.FormatInt(request.ExpiresAtMS, 10),
		request.PolicyDigest, action}
	fields = append(fields, request.Predecessor.fields()...)
	fields = append(fields, request.Successor.fields()...)
	fields = append(fields, changeFields...)
	mac, err := windowsRelayHostFrameMAC(secret, windowsRelayDenyTransitionRequestDomain, fields)
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(mac)
	wire, err := json.Marshal(struct {
		Operation string                            `json:"operation"`
		Request   windowsRelayDenyTransitionRequest `json:"request"`
	}{"deny-policy-transition", request})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestWindowsRelayDenyTransitionWireRequiresExactSignedScope(t *testing.T) {
	binding := windowsRelayWorkerBinding{Project: "pawtalk-" + strings.Repeat("1", 12),
		RelayID: strings.Repeat("2", 64), Generation: strings.Repeat("3", 64), RuntimeID: strings.Repeat("4", 32)}
	secret := [32]byte{1, 2, 3}
	for _, change := range []*windowsRelayDenyTransitionChange{nil,
		{ProfileID: strings.Repeat("5", 64), ExpectedRevision: 1, Banned: true, ChangedAtMS: 100}} {
		wire := testWindowsRelayDenyTransitionRequest(t, binding, secret, "prepare", change)
		if _, _, err := verifyWindowsRelayDenyTransitionRequest(wire, binding, secret, time.Now()); err != nil {
			t.Fatal(err)
		}
		for _, tampered := range [][]byte{
			[]byte(strings.Replace(string(wire), `"action":"prepare"`, `"action":"finalize"`, 1)),
			[]byte(strings.Replace(string(wire), `"revision":3`, `"revision":4`, 1)),
			[]byte(strings.Replace(string(wire), binding.Project, "pawtalk-ffffffffffff", 1)),
			[]byte(strings.Replace(string(wire), `"version":1`, `"version":1,"version":1`, 1)),
		} {
			if _, _, err := verifyWindowsRelayDenyTransitionRequest(tampered, binding, secret, time.Now()); err == nil {
				t.Fatal("accepted changed v3 transition")
			}
		}
		if _, _, err := verifyWindowsRelayDenyTransitionRequest(wire, binding, secret,
			time.Now().Add(6*time.Second)); err == nil {
			t.Fatal("accepted expired v3 transition")
		}
	}
}

func TestWindowsRelayDenyTransitionPolicyProjectsExactRows(t *testing.T) {
	doc := windowsRelayDenyPolicyDocument{rows: []any{[]any{strings.Repeat("1", 64), true,
		json.Number("2"), json.Number("10")}}}
	rows, digest, err := doc.projectedRows(nil)
	if err != nil || len(rows) != 1 || !windowsRelayLaunchHex(digest, 64) {
		t.Fatal("unchanged projection failed", err)
	}
	change := &windowsRelayDenyTransitionChange{ProfileID: strings.Repeat("2", 64),
		ExpectedRevision: 0, Banned: true, ChangedAtMS: 20}
	rows, changedDigest, err := doc.projectedRows(change)
	if err != nil || len(rows) != 2 || changedDigest == digest || len(doc.rows) != 1 {
		t.Fatal("moderation projection failed", err)
	}
	change.ExpectedRevision = 1
	if _, _, err := doc.projectedRows(change); err == nil {
		t.Fatal("accepted stale moderation revision")
	}
}

func TestWindowsRelayDenyTransitionDecodesEstablishedPolicy(t *testing.T) {
	key, marker, policy, head, digest := testWindowsRelayDenyPolicyFixture(t)
	project := "pawtalk-" + strings.Repeat("a", 12)
	relayID, generation := strings.Repeat("b", 64), strings.Repeat("c", 64)
	doc, err := decodeWindowsRelayDenyPolicyDocument(key, marker, policy, project, relayID, generation)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(doc.key[:])
	parsed, valid := windowsRelayDenyPolicyHead(doc.state["head"])
	if !valid || parsed.Revision != 1 || parsed.Operation != head.operation || parsed.Digest != head.digest {
		t.Fatal("established policy head changed")
	}
	_, actual, err := doc.projectedRows(nil)
	if err != nil || actual != digest {
		t.Fatal("established policy projection changed", err)
	}
}

func TestWindowsRelayDenyTransitionDecodesPythonPolicy(t *testing.T) {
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
    key=bytes(range(32))
    policy=relay_deny_policy.RelayDenyPolicy(Path(root),project,relay_id,key,max_rows=100000)
    with patch.object(config,'secure'), patch.object(controller,'admin',return_value=True), patch.object(policy,'_require_confirmed_anchor'):
        policy.establish_verified(generation,head,[],relay_deny_policy.deny_policy_digest([]))
    print(json.dumps({'key':key.hex(), 'marker':policy._marker.read_text(),
        'policy':policy._path.read_text(), 'project':project,
        'relayId':relay_id, 'generation':generation}))
`
	command := exec.Command(python, "-c", script)
	command.Env = append(os.Environ(), "PYTHONPATH="+filepath.Join("..", "..", "linux"),
		"PYTHONDONTWRITEBYTECODE=1")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("Python established deny store failed: %v: %s", err, output)
	}
	var fixture struct{ Key, Marker, Policy, Project, RelayID, Generation string }
	if json.Unmarshal(output, &fixture) != nil {
		t.Fatal("invalid Python policy fixture")
	}
	doc, err := decodeWindowsRelayDenyPolicyDocument([]byte(fixture.Key), []byte(fixture.Marker),
		[]byte(fixture.Policy), fixture.Project, fixture.RelayID, fixture.Generation)
	if err != nil {
		t.Fatal("native transition rejected Python policy", err)
	}
	defer clear(doc.key[:])
	_, digest, err := doc.projectedRows(nil)
	if err != nil || digest != "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945" {
		t.Fatal("empty Python policy projection changed", err)
	}
}

func TestWindowsRelayDenyTransitionReadsPolicyWhileHostHoldsWritableControl(t *testing.T) {
	control, err := os.MkdirTemp(".", ".relay-control-share-")
	if err != nil {
		t.Fatal(err)
	}
	control, err = filepath.Abs(control)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(control, "policy.json")
	t.Cleanup(func() { _ = os.Remove(path); _ = os.Remove(control) })
	if err := os.WriteFile(path, []byte("protected"), 0600); err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(wide(control), windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(handle)
	if file, parents, err := pinWindowsRelayPlanFile(path, func(windows.Handle) bool { return true }); err == nil {
		file.Close()
		parents.close()
		t.Fatal("read-only directory pin ignored active Host writer")
	}
	if pins, pinErr := pinWindowsRelayLaunchDirectoriesWithControlWriteShare(control, true); pinErr != nil {
		t.Fatalf("control directory pin: %v", pinErr)
	} else {
		pins.close()
	}
	file, parents, err := pinWindowsRelayPlanFileWithControlShare(path,
		func(windows.Handle) bool { return true }, true)
	if err != nil {
		t.Fatal("Host-held control reader failed", err)
	}
	defer parents.close()
	defer file.Close()
	content, err := io.ReadAll(file)
	if err != nil || string(content) != "protected" {
		t.Fatal("Host-held control reader changed the file", err)
	}
	if err := os.WriteFile(path, []byte("replacement"), 0600); err == nil {
		t.Fatal("pinned policy permitted in-place replacement during page exchange")
	}
	if err := os.Rename(path, path+".renamed"); err == nil {
		t.Fatal("pinned policy permitted rename during page exchange")
	}
	content, err = os.ReadFile(path)
	if err != nil || string(content) != "protected" {
		t.Fatal("pinned policy bytes changed after denied replacement", err)
	}
}
