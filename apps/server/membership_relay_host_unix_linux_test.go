package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayManagerUnixFixture = `
import json
from pathlib import Path
import socket
import sys
from unittest.mock import patch

sys.path.insert(0, sys.argv[1])
from pawtalk_manager import controller, release

fixture = json.load(sys.stdin)
authority = controller.Controller(Path(sys.argv[2])).relay_recovery
path = sys.argv[3]
binding = fixture['binding']
secret = bytes.fromhex(fixture['key'])
peer = tuple(fixture['peer'])
artifacts = {'compose': {'sha256:' + 'a' * 64: 2}, 'windows': {'b' * 64: 2}}
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener, patch.object(
        controller, 'admin', return_value=True), patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', artifacts):
    listener.bind(path)
    Path(path).chmod(0o600)
    listener.listen(1)
    listener.settimeout(15)
    print('ready', flush=True)
    for index in range(8):
        connection, _ = listener.accept()
        with connection:
            expected_peer = (peer[0] + 1, *peer[1:]) if index == 2 else peer
            try:
                authority.serve_runtime_connection(connection, binding, secret, expected_peer)
            except (EOFError, OSError, ValueError):
                pass
`

func TestRelayHostUnixTransportAgainstManager(t *testing.T) {
	python, source := relayManagerPython(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	directory := t.TempDir()
	path := filepath.Join(directory, "host.sock")
	binding, initial, secret, _ := relayHostObservationFixture()
	initial.Revision = 1
	next := relayHostAuthorityHead{Revision: 2, Operation: strings.Repeat("4", 64), Digest: strings.Repeat("5", 64)}
	provisioned, err := runRelayManagerAuthorityFixture(t, ctx, python, source, directory,
		map[string]any{"binding": binding, "phase": "provision", "initial": initial})
	if err != nil || provisioned.Committed != initial || provisioned.Pending != nil {
		t.Fatalf("provision Manager for Unix socket fixture: %v", err)
	}
	configuration, err := json.Marshal(map[string]any{"binding": binding, "key": hex.EncodeToString(secret[:]),
		"peer": [3]int{os.Getpid(), os.Geteuid(), os.Getegid()}})
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, python, "-B", "-I", "-c", relayManagerUnixFixture, source, directory, path)
	child.Stdin = bytes.NewReader(configuration)
	var diagnostics bytes.Buffer
	child.Stderr = &diagnostics
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			cancel()
			_ = child.Wait()
		}
	}()
	ready := bufio.NewScanner(stdout)
	if !ready.Scan() || ready.Text() != "ready" {
		err := child.Wait()
		waited = true
		t.Fatalf("Manager did not listen on the Unix socket: %v, %s", err, diagnostics.String())
	}

	transport := relayHostUnixTransport{path: path, peer: relayHostUnixPeer{
		pid: int32(child.Process.Pid), uid: uint32(os.Geteuid()), gid: uint32(os.Getegid()),
	}}
	clock := time.Now
	scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
	observe := func(transport relayHostUnixTransport, head relayHostAuthorityHead, want error) {
		t.Helper()
		observed, err := queryRelayHostObservation(ctx, binding, head, secret, clock, transport.observe)
		if !errors.Is(err, want) || (want == nil && !observed.matches(binding, scope, head, clock())) ||
			(want != nil && observed != (verifiedRelayHostObservation{})) {
			t.Fatalf("Unix observation = %v, want %v", err, want)
		}
	}
	observe(transport, initial, nil)
	wrongManager := transport
	wrongManager.peer.pid++
	observe(wrongManager, initial, errRelayHostObservationDenied)
	// The third connection is refused by the Manager's own OS peer check.
	observe(transport, initial, errRelayHostObservationDenied)

	if err := queryRelayHostTransition(ctx, binding, relayHostPrepare, initial, next, secret, clock, transport.transition); err != nil {
		t.Fatalf("Unix prepare: %v", err)
	}
	observe(transport, initial, errRelayHostObservationDenied)
	if err := queryRelayHostTransition(ctx, binding, relayHostFinalize, initial, next, secret, clock, transport.transition); err != nil {
		t.Fatalf("Unix finalize: %v", err)
	}
	observe(transport, next, nil)
	observe(transport, initial, errRelayHostObservationDenied)
	err = child.Wait()
	waited = true
	if err != nil {
		t.Fatalf("Manager Unix fixture did not exit cleanly: %v, %s", err, diagnostics.String())
	}
}
