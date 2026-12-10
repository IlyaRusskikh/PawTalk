//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const foreignDenyHostClient = `
import socket
import sys

wire = sys.stdin.buffer.read(4097)
if not wire or len(wire) > 4096:
    sys.exit(2)
client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
client.settimeout(3)
client.connect(sys.argv[1])
try:
    client.sendall(len(wire).to_bytes(4, 'big') + wire)
    client.shutdown(socket.SHUT_WR)
    reply = client.recv(4)
except (BrokenPipeError, ConnectionResetError):
    reply = b''
if reply:
    sys.exit(3)
print('denied')
`

func managerDenyPostResetTransport(t *testing.T, root string, binding relayHostBinding, secret [32]byte) relayHostUnixTransport {
	t.Helper()
	executable, source := relayManagerPython(t)
	path := filepath.Join(t.TempDir(), "v3.sock")
	if len(path) >= 100 {
		t.Fatal("post-reset Manager socket path is too long")
	}
	child := exec.Command(executable, "-B", "-I", "-c", managerDenyPostResetRuntimeFixture, source, root)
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
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
	setup, err := json.Marshal(map[string]any{"binding": binding, "secret": hex.EncodeToString(secret[:]),
		"path": path, "expectedPeer": []int{os.Getpid(), os.Geteuid(), os.Getegid()}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := input.Write(append(setup, '\n')); err != nil {
		t.Fatal(err)
	}
	_ = input.Close()
	ready, err := bufio.NewReader(output).ReadString('\n')
	if err != nil || ready != "ready\n" {
		t.Fatalf("post-reset Manager socket did not start: %q, %v, %s", ready, err, stderr.String())
	}
	return relayHostUnixTransport{path: path, peer: relayHostUnixPeer{pid: int32(child.Process.Pid),
		uid: uint32(os.Geteuid()), gid: uint32(os.Getegid())}}
}

func verifyPostResetPeerAndLoss(t *testing.T, root string, gate *relayAuthorityGate,
	transport relayHostUnixTransport, binding relayHostBinding, secret [32]byte) {
	t.Helper()
	head, err := gate.authority.readStartupHead(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	wrong := transport
	wrong.peer.pid++
	if _, err := queryRelayDenyPolicyCapability(t.Context(), binding, head, secret, time.Now,
		wrong.exchangeDenyPolicy); err == nil {
		t.Fatal("foreign Manager Unix peer supplied v3 authority")
	}
	baseline, err := queryRelayDenyPolicyCapability(t.Context(), binding, head, secret, time.Now,
		transport.exchangeDenyPolicy)
	if err != nil || !baseline.Available {
		t.Fatalf("current v3 authority missing before foreign client: %v", err)
	}
	executable, _ := relayManagerPython(t)
	foreign := func(ctx context.Context, wire []byte) ([]byte, error) {
		child := exec.CommandContext(ctx, executable, "-B", "-I", "-c", foreignDenyHostClient, transport.path)
		child.Stdin = bytes.NewReader(wire)
		output, err := child.CombinedOutput()
		if err != nil || string(output) != "denied\n" {
			t.Fatalf("foreign signed client received a Host response: %q, %v", output, err)
		}
		return nil, errRelayHostObservationDenied
	}
	successor := relayHostAuthorityHead{Revision: head.Revision + 1,
		Operation: strings.Repeat("0", 64), Digest: strings.Repeat("a", 64)}
	if err := queryRelayDenyPolicyTransition(t.Context(), binding, "prepare", head, successor,
		baseline.PolicyDigest, nil, secret, time.Now, foreign); err == nil {
		t.Fatal("foreign signed client prepared the Host authority")
	}
	after, err := queryRelayDenyPolicyCapability(t.Context(), binding, head, secret, time.Now,
		transport.exchangeDenyPolicy)
	if err != nil || !after.Available || after.PolicyDigest != baseline.PolicyDigest {
		t.Fatalf("foreign signed client changed the Host policy: %+v %v", after, err)
	}
	if _, _, err := gate.observeCurrent(t.Context()); err != nil {
		t.Fatalf("foreign signed client changed the committed Host head: %v", err)
	}
	marker := filepath.Join(root, "var", "lib", "pawtalk-manager", "relay-deny-policy-activated-v1.json")
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gate.observeCurrent(context.Background()); err == nil {
		t.Fatal("lost protected policy still authorized v3 Relay effects")
	}
}
