//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRelayCapacityObservationReadsExactFSCInOneSnapshot(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	store := fixture.runtime.store
	if _, err := store.db.ExecContext(t.Context(), `PRAGMA journal_mode=WAL`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(t.Context(), `PRAGMA synchronous=FULL`); err != nil {
		t.Fatal(err)
	}
	if err := store.createRelayCapacityProjectionTable(t.Context()); err != nil {
		t.Fatal(err)
	}
	read := func() map[string]any {
		t.Helper()
		observation, err := readRelayCapacityObservation(t.Context(), store, fixture.scope)
		if err != nil {
			t.Fatal(err)
		}
		f := observation["f"].(map[string]any)
		if f["revision"] != "1" || f["operation"] != fixture.initial.Operation || f["digest"] != fixture.initial.Digest {
			t.Fatalf("foreign or partial F: %v", f)
		}
		return observation
	}
	if observation := read(); observation["s"] != nil || observation["c"] != nil {
		t.Fatalf("fresh S/C was not explicitly absent: %v", observation)
	}
	commandRaw, _ := json.Marshal(map[string]any{
		"wireVersion": "1", "commandRevision": "1", "operationID": strings.Repeat("3", 64),
		"desiredState": "DRAIN", "hostAuthorityID": strings.Repeat("4", 64),
		"authorityEpoch": strings.Repeat("5", 64), "hostAuthorityHead": fixture.initial.Digest,
		"relayID": fixture.scope.RelayID, "relayGeneration": fixture.scope.GenerationID,
		"capacityRevision": "1", "policyDigest": strings.Repeat("6", 64),
		"runtimeInstanceID": strings.Repeat("7", 64), "sessionNonce": strings.Repeat("8", 64),
	})
	projectionRaw, _ := json.Marshal(map[string]any{
		"schemaVersion": "1", "hostAuthorityID": strings.Repeat("4", 64),
		"authorityEpoch": strings.Repeat("5", 64), "relayID": fixture.scope.RelayID,
		"relayGeneration": fixture.scope.GenerationID, "capacityRevision": "1",
		"policyDigest": strings.Repeat("6", 64), "capacityHeadDigest": strings.Repeat("a", 64),
	})
	if err := store.commitRelayCapacityProjection(t.Context(), projectionRaw, commandRaw, nil); err != nil {
		t.Fatal(err)
	}
	observation := read()
	if observation["s"].(map[string]any)["capacityHeadDigest"] != strings.Repeat("a", 64) ||
		observation["c"].(map[string]any)["commandRevision"] != "1" {
		t.Fatalf("S/C snapshot did not match committed row: %v", observation)
	}
	if _, err := store.db.ExecContext(t.Context(), `DELETE FROM relay_capacity_projection`); err != nil {
		t.Fatal(err)
	}
	if observation := read(); observation["s"] != nil || observation["c"] != nil {
		t.Fatalf("rolled-back S/C was silently reconstructed: %v", observation)
	}
}

const pythonCapacityObservationPeerFixture = `
import json,os,socket,struct,sys
from time import monotonic
from pawtalk_manager.relay_capacity_observation import CapacityObservationCache
from pawtalk_manager.relay_capacity_wire import NeutralCapacityWire,_read_frame,_write_frame
RUNTIME='7'*64
SESSION='8'*64
PEER=(os.getppid(),65532,65532)
scope=json.loads(os.environ['OBSERVATION_SCOPE'])
cache=CapacityObservationCache(lambda: scope)
channel=NeutralCapacityWire(bytes(range(1,33)),
 lambda runtime,session,peer: (runtime,session,peer)==(RUNTIME,SESSION,PEER),
 lambda command: False,observation_cache=cache)
listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
listener.bind(os.environ['OBSERVATION_SOCKET'])
listener.listen(8)
print('READY',flush=True)
for index in range(8):
 connection,_=listener.accept()
 with connection:
  try:
   peer=struct.unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
   deadline=monotonic()+5
   _write_frame(connection,channel.exchange(_read_frame(connection,deadline),peer),deadline)
  except Exception as error:
   print('DENIED',index,type(error).__name__,str(error),file=sys.stderr,flush=True)
 if index in (1,3):
  print(json.dumps(cache.snapshot(RUNTIME,SESSION,PEER),sort_keys=True),flush=True)
listener.close()
`

func TestRelayCapacityObservationActualPeerAndReplay(t *testing.T) {
	if os.Geteuid() != 65532 {
		t.Skip("run as uid 65532 for actual Linux SO_PEERCRED fixture")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python 3 unavailable")
	}
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	store := fixture.runtime.store
	if _, err := store.db.ExecContext(t.Context(), `PRAGMA journal_mode=WAL`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(t.Context(), `PRAGMA synchronous=FULL`); err != nil {
		t.Fatal(err)
	}
	if err := store.createRelayCapacityProjectionTable(t.Context()); err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	for index := range key {
		key[index] = byte(index + 1)
	}
	const runtimeID = "7777777777777777777777777777777777777777777777777777777777777777"
	const sessionNonce = "8888888888888888888888888888888888888888888888888888888888888888"
	scope := map[string]any{"hostAuthorityID": strings.Repeat("4", 64),
		"authorityEpoch": strings.Repeat("5", 64), "relayID": fixture.scope.RelayID,
		"relayGeneration": fixture.scope.GenerationID}
	scopeRaw, _ := json.Marshal(scope)
	socketPath := filepath.Join(t.TempDir(), "capacity.sock")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	process := exec.CommandContext(ctx, python, "-u", "-c", pythonCapacityObservationPeerFixture)
	process.Env = append(os.Environ(),
		"PYTHONPATH="+filepath.Join("..", "manager", "linux"),
		"OBSERVATION_SOCKET="+socketPath, "OBSERVATION_SCOPE="+string(scopeRaw))
	stdout, err := process.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	process.Stderr = &stderr
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = process.Wait() }()
	reader := bufio.NewReader(stdout)
	if line, err := reader.ReadString('\n'); err != nil || strings.TrimSpace(line) != "READY" {
		t.Fatalf("Host fixture did not start: %q, %v, %s", line, err, stderr.String())
	}
	client, err := newRelayCapacityNeutralClient(socketPath, key, runtimeID, sessionNonce)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.observeCurrent(ctx, store, fixture.scope); err != nil {
		t.Fatalf("actual two-process observation failed: %v; %s", err, stderr.String())
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("Host did not retain observation: %v; %s", err, stderr.String())
	}
	var observed map[string]any
	if json.Unmarshal([]byte(line), &observed) != nil || observed["s"] != nil || observed["c"] != nil ||
		observed["scope"].(map[string]any)["relayID"] != fixture.scope.RelayID ||
		observed["f"].(map[string]any)["digest"] != fixture.initial.Digest {
		t.Fatalf("Host retained wrong exact observation: %s", line)
	}
	commandRaw, _ := json.Marshal(map[string]any{
		"wireVersion": "1", "commandRevision": "1", "operationID": strings.Repeat("3", 64),
		"desiredState": "DRAIN", "hostAuthorityID": scope["hostAuthorityID"],
		"authorityEpoch": scope["authorityEpoch"], "hostAuthorityHead": fixture.initial.Digest,
		"relayID": fixture.scope.RelayID, "relayGeneration": fixture.scope.GenerationID,
		"capacityRevision": "1", "policyDigest": strings.Repeat("6", 64),
		"runtimeInstanceID": runtimeID, "sessionNonce": sessionNonce,
	})
	projectionRaw, _ := json.Marshal(map[string]any{
		"schemaVersion": "1", "hostAuthorityID": scope["hostAuthorityID"],
		"authorityEpoch": scope["authorityEpoch"], "relayID": fixture.scope.RelayID,
		"relayGeneration": fixture.scope.GenerationID, "capacityRevision": "1",
		"policyDigest": strings.Repeat("6", 64), "capacityHeadDigest": strings.Repeat("a", 64),
	})
	if err := store.commitRelayCapacityProjection(t.Context(), projectionRaw, commandRaw, nil); err != nil {
		t.Fatal(err)
	}
	if err := client.observeCurrent(ctx, store, fixture.scope); err != nil {
		t.Fatalf("committed S/C observation failed: %v; %s", err, stderr.String())
	}
	line, err = reader.ReadString('\n')
	if err != nil || json.Unmarshal([]byte(line), &observed) != nil ||
		observed["s"].(map[string]any)["capacityHeadDigest"] != strings.Repeat("a", 64) ||
		observed["c"].(map[string]any)["commandRevision"] != "1" {
		t.Fatalf("Host retained wrong committed S/C: %q, %v; %s", line, err, stderr.String())
	}
	oldRuntime, err := newRelayCapacityNeutralClient(socketPath, key, strings.Repeat("9", 64), sessionNonce)
	if err != nil {
		t.Fatal(err)
	}
	if err := oldRuntime.observeCurrent(ctx, store, fixture.scope); err == nil {
		t.Fatal("old runtime was accepted")
	}
	foreign := exec.CommandContext(ctx, python, "-c", `
import os,socket
from time import monotonic
from pawtalk_manager.relay_capacity_wire import _signed,_write_frame,_read_frame,REQUEST_DOMAIN
from pawtalk_manager.relay_capacity_records import ZERO_DIGEST
value={'wireVersion':'1','kind':'OBSERVE_CHALLENGE','runtimeInstanceID':'7'*64,
 'sessionNonce':'8'*64,'requestNonce':'c'*64,'commandRevision':'0',
 'commandDigest':ZERO_DIGEST,'operationID':ZERO_DIGEST,'state':'NONE'}
with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as connection:
 connection.connect(os.environ['OBSERVATION_SOCKET'])
 _write_frame(connection,_signed(value,bytes(range(1,33)),REQUEST_DOMAIN),monotonic()+5)
 try: _read_frame(connection,monotonic()+5)
 except Exception: pass
 else: raise SystemExit('foreign peer received a challenge')
`)
	foreign.Env = process.Env
	if output, err := foreign.CombinedOutput(); err != nil {
		t.Fatalf("foreign peer rejection: %v; %s", err, output)
	}
	request := map[string]any{"wireVersion": "1", "kind": "OBSERVE_CHALLENGE", "runtimeInstanceID": runtimeID,
		"sessionNonce": sessionNonce, "requestNonce": strings.Repeat("d", 64),
		"commandRevision": "0", "commandDigest": relayCapacityZeroDigest,
		"operationID": relayCapacityZeroDigest, "state": "NONE"}
	signed, err := relayCapacityNeutralSigned(request, key, relayCapacityNeutralRequestDomain)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := json.Marshal(signed)
	replay := func() bool {
		connection, err := net.Dial("unix", socketPath)
		if err != nil {
			t.Fatal(err)
		}
		defer connection.Close()
		_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
		frame := binary.BigEndian.AppendUint32(nil, uint32(len(wire)))
		if _, err := connection.Write(append(frame, wire...)); err != nil {
			return false
		}
		var header [4]byte
		if _, err := io.ReadFull(connection, header[:]); err != nil {
			return false
		}
		return binary.BigEndian.Uint32(header[:]) > 0
	}
	if !replay() || replay() {
		t.Fatal("one-use observation request replay was accepted")
	}
}
