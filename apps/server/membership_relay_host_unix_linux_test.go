package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayComposePeerAcceptsRootWithNonzeroPID(t *testing.T) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("requires a root Host fixture")
	}
	path := filepath.Join(t.TempDir(), "host.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	transport := relayHostUnixTransport{path: path, composeHost: true}
	connection, err := transport.open(ctx)
	if err != nil {
		t.Fatalf("root Host socket with real PID was refused: %v", err)
	}
	defer connection.Close()
	raw, err := connection.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var peer *syscall.Ucred
	if err := raw.Control(func(fd uintptr) {
		peer, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil || peer == nil || peer.Pid <= 0 || peer.Uid != 0 || peer.Gid != 0 {
		t.Fatalf("fixture lacked a nonzero root peer: %+v, %v", peer, err)
	}
}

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

func TestRelayHostComposeTransportAcrossPIDNamespaces(t *testing.T) {
	runtimeRoot, rendezvous := os.Getenv("PAWTALK_TEST_COMPOSE_RELAY_SOCKET"), os.Getenv("PAWTALK_TEST_COMPOSE_RELAY_RENDEZVOUS")
	if runtimeRoot == "" && rendezvous == "" {
		t.Skip("requires the opt-in two-container Relay host fixture")
	}
	if !filepath.IsAbs(runtimeRoot) || !filepath.IsAbs(rendezvous) || os.Getpid() != 1 || os.Geteuid() != 65532 || os.Getegid() != 65532 {
		t.Fatal("the Server fixture must run as isolated PID 1 and UID/GID 65532")
	}
	if os.Getenv("PAWTALK_TEST_COMPOSE_RELAY_WRITABLE") == "1" {
		if _, secret, err := newRelayComposeHostTransport(runtimeRoot); !errors.Is(err, errRelayHostObservationDenied) || secret != [32]byte{} {
			t.Fatalf("writable runtime mount yielded access: %v", err)
		}
		return
	}
	if os.Getenv("PAWTALK_TEST_COMPOSE_RELAY_EMPTY") == "1" {
		var directory syscall.Stat_t
		var mount syscall.Statfs_t
		if syscall.Stat(runtimeRoot, &directory) != nil || directory.Uid != 0 || directory.Gid != 65532 ||
			directory.Mode != syscall.S_IFDIR|0750 || syscall.Statfs(runtimeRoot, &mount) != nil || mount.Flags&relayHostMountReadOnly == 0 {
			t.Fatal("empty runtime fixture did not have the correct root ownership, mode and read-only mount")
		}
		if entries, err := os.ReadDir(runtimeRoot); err != nil || len(entries) != 0 {
			t.Fatalf("empty runtime mount has %d entries: %v", len(entries), err)
		}
		transport, secret, err := newRelayComposeHostTransport(runtimeRoot)
		if !errors.Is(err, errRelayHostObservationDenied) || secret != [32]byte{} || transport != (relayHostUnixTransport{}) {
			t.Fatalf("empty runtime mount yielded a Relay credential or transport: %v", err)
		}
		t.Log("empty read-only runtime mount denied, with no Relay key or transport")
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		data, err := os.ReadFile(rendezvous)
		if err == nil {
			var managerReady bool
			if err := json.Unmarshal(data, &managerReady); err != nil || !managerReady {
				t.Fatalf("invalid Manager rendezvous: %v", err)
			}
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatal("Manager did not publish its socket rendezvous")
		case <-ticker.C:
		}
	}
	transport, secret, err := newRelayComposeHostTransport(runtimeRoot)
	if err != nil {
		t.Fatalf("open read-only Manager runtime mount: %v", err)
	}
	binding, initial, _, _ := relayHostObservationFixture()
	initial.Revision = 1
	next := relayHostAuthorityHead{Revision: 2, Operation: strings.Repeat("4", 64), Digest: strings.Repeat("5", 64)}
	scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
	observe := func(head relayHostAuthorityHead, key [32]byte, want error) {
		t.Helper()
		observation, err := queryRelayHostObservation(ctx, binding, head, key, time.Now, transport.observe)
		if !errors.Is(err, want) || (want == nil && !observation.matches(binding, scope, head, time.Now())) ||
			(want != nil && observation != (verifiedRelayHostObservation{})) {
			t.Fatalf("cross-namespace observation = %v, want %v", err, want)
		}
	}
	observe(initial, secret, nil)
	var wrongKey [32]byte
	if _, err := rand.Read(wrongKey[:]); err != nil || wrongKey == secret || wrongKey == ([32]byte{}) {
		t.Fatal("unable to generate an independent test key")
	}
	observe(initial, wrongKey, errRelayHostObservationDenied)
	// The Manager fixture refuses the third connection using a different host PID.
	observe(initial, secret, errRelayHostObservationDenied)
	if err := queryRelayHostTransition(ctx, binding, relayHostPrepare, initial, next, secret, time.Now, transport.transition); err != nil {
		t.Fatalf("cross-namespace prepare: %v", err)
	}
	observe(initial, secret, errRelayHostObservationDenied)
	if err := queryRelayHostTransition(ctx, binding, relayHostFinalize, initial, next, secret, time.Now, transport.transition); err != nil {
		t.Fatalf("cross-namespace finalize: %v", err)
	}
	observe(next, secret, nil)
	observe(initial, secret, errRelayHostObservationDenied)
}
