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
	"testing"
	"time"
)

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
	marker := filepath.Join(root, "var", "lib", "pawtalk-manager", "relay-deny-policy-activated-v1.json")
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gate.observeCurrent(context.Background()); err == nil {
		t.Fatal("lost protected policy still authorized v3 Relay effects")
	}
}
