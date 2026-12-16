//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayCapacityObservedHostRequiresFreshExactStoreSnapshot(t *testing.T) {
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
	path := filepath.Join(t.TempDir(), "capacity.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	const runtime = "7777777777777777777777777777777777777777777777777777777777777777"
	const session = "8888888888888888888888888888888888888888888888888888888888888888"
	scope := map[string]any{"hostAuthorityID": strings.Repeat("4", 64),
		"authorityEpoch": strings.Repeat("5", 64), "relayID": fixture.scope.RelayID,
		"relayGeneration": fixture.scope.GenerationID}
	commandRaw, _ := json.Marshal(map[string]any{
		"wireVersion": "1", "commandRevision": "1", "operationID": strings.Repeat("3", 64),
		"desiredState": "DRAIN", "hostAuthorityID": scope["hostAuthorityID"],
		"authorityEpoch": scope["authorityEpoch"], "hostAuthorityHead": fixture.initial.Digest,
		"relayID": fixture.scope.RelayID, "relayGeneration": fixture.scope.GenerationID,
		"capacityRevision": "1", "policyDigest": strings.Repeat("6", 64),
		"runtimeInstanceID": runtime, "sessionNonce": session,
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
	client, err := newRelayCapacityNeutralClient(path, key, runtime, session)
	if err != nil {
		t.Fatal(err)
	}
	host, err := newRelayCapacityObservedHost(client, store, fixture.scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newRelayCapacityObservedHost(client, nil, fixture.scope); err == nil {
		t.Fatal("observed Host accepted no protected store")
	}
	var openRecord map[string]any
	if err := json.Unmarshal(commandRaw, &openRecord); err != nil {
		t.Fatal(err)
	}
	openRecord["desiredState"] = "OPEN"
	openRecord["commandRevision"] = "2"
	openRecord["operationID"] = strings.Repeat("c", 64)
	openRaw, _ := json.Marshal(openRecord)
	command, err := decodeRelayCapacityCommand(openRaw)
	if err != nil {
		t.Fatal(err)
	}
	checked := make(chan error, 1)
	size := make(chan int, 1)
	go func() {
		read := func() (map[string]any, net.Conn, error) {
			connection, err := listener.Accept()
			if err != nil {
				return nil, nil, err
			}
			_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
			var header [4]byte
			if _, err := io.ReadFull(connection, header[:]); err != nil {
				connection.Close()
				return nil, nil, err
			}
			length := binary.BigEndian.Uint32(header[:])
			if length == 0 || length > relayCapacityNeutralFrameLimit {
				connection.Close()
				return nil, nil, errRelayCapacityNeutral
			}
			body := make([]byte, length)
			if _, err := io.ReadFull(connection, body); err != nil {
				connection.Close()
				return nil, nil, err
			}
			record, err := decodeRelayCapacityRecord(body)
			return record, connection, err
		}
		request, connection, err := read()
		if err != nil {
			checked <- err
			return
		}
		if relayCapacityString(request, "kind") != "OBSERVE_CHALLENGE" {
			connection.Close()
			checked <- errRelayCapacityNeutral
			return
		}
		challenge := map[string]any{"wireVersion": "1", "kind": "CHALLENGE", "runtimeInstanceID": runtime,
			"requestNonce": request["requestNonce"], "sessionNonce": session,
			"commandRevision": "0", "commandDigest": relayCapacityZeroDigest,
			"operationID": relayCapacityZeroDigest, "state": "NONE", "command": map[string]any{},
			"observationNonce": strings.Repeat("b", 64), "observationScope": scope}
		signed, _ := relayCapacityNeutralSigned(challenge, key, relayCapacityNeutralResponseDomain)
		body, _ := json.Marshal(signed)
		frame := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
		_, err = connection.Write(append(frame, body...))
		connection.Close()
		if err != nil {
			checked <- err
			return
		}
		request, connection, err = read()
		if err != nil {
			checked <- err
			return
		}
		defer connection.Close()
		payload, err := relayCapacityPayload(request, "mac")
		if err != nil || relayCapacityString(request, "mac") !=
			hex.EncodeToString(relayCapacityMAC(key, relayCapacityNeutralQualifiedDomain, payload)) ||
			relayCapacityString(request, "kind") != "GET_CAPACITY" ||
			relayCapacityString(request, "observationNonce") != strings.Repeat("b", 64) {
			checked <- errRelayCapacityNeutral
			return
		}
		observed, ok := request["observation"].(map[string]any)
		if !ok || observed["s"] == nil || observed["c"] == nil ||
			observed["scope"].(map[string]any)["relayID"] != fixture.scope.RelayID ||
			observed["f"].(map[string]any)["digest"] != fixture.initial.Digest {
			checked <- errRelayCapacityNeutral
			return
		}
		encoded, _ := json.Marshal(request)
		size <- len(encoded)
		checked <- nil
	}()
	// Use the fixture's actual F and S. A mismatched policy proof cannot open.
	localF := fixture.initial
	_, err = host.getCapacity(t.Context(), command, localF, projectionRaw,
		func() time.Time { return time.UnixMilli(12000) })
	if err == nil {
		t.Fatal("unrelated Host proof was accepted")
	}
	if captured := <-checked; captured != nil {
		t.Fatalf("fresh qualified request shape: %v", captured)
	}
	if length := <-size; length > relayCapacityNeutralFrameLimit {
		t.Fatalf("qualified GET frame exceeded limit: %d", length)
	} else {
		t.Logf("qualified GET with exact S/C: %d bytes", length)
	}
}

const pythonQualifiedObservedHostFixture = `
import json,os,socket,struct,sys
from time import monotonic
from pawtalk_manager.relay_capacity_observation import CapacityObservationCache
from pawtalk_manager.relay_capacity_wire import NeutralCapacityWire,_read_frame,_write_frame
command=json.loads(os.environ['CAPACITY_COMMAND'])
scope=json.loads(os.environ['CAPACITY_SCOPE'])
f=json.loads(os.environ['CAPACITY_F'])
s=json.loads(os.environ['CAPACITY_S'])
c=json.loads(os.environ['CAPACITY_C'])
proof=json.loads(os.environ['CAPACITY_PROOF'])
runtime=command['runtimeInstanceID']
session=command['sessionNonce']
peer=(os.getppid(),65532,65532)
cache=CapacityObservationCache(lambda:scope)
def provide(current,nonce,caller,predicates):
 if current != command or caller != peer: raise ValueError('foreign command')
 live_f,server_c,server_s=predicates
 if not live_f(current,{'revision':int(f['revision']),'operation':f['operation'],'digest':f['digest']},caller):
  raise ValueError('stale F')
 if not server_c(current,c['commandRevision'],c['commandDigest']) or not server_s(current,s):
  raise ValueError('stale S/C')
 return dict(proof,requestNonce=nonce)
channel=NeutralCapacityWire(bytes(range(1,33)),
 lambda r,x,p:(r,x,p)==(runtime,session,peer),lambda _:True,provide,cache)
channel.publish(command)
listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
listener.bind(os.environ['CAPACITY_SOCKET'])
listener.listen(4)
print('READY',flush=True)
for _ in range(4):
 connection,_=listener.accept()
 with connection:
  try:
   actual=struct.unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
   deadline=monotonic()+5
   answer=channel.exchange(_read_frame(connection,deadline),actual)
   _write_frame(connection,answer,deadline)
  except Exception as error:
   print(type(error).__name__,str(error),file=sys.stderr,flush=True)
listener.close()
`

func TestRelayCapacityObservedHostGoSQLiteToPythonQualifiedGet(t *testing.T) {
	if os.Geteuid() != 65532 {
		t.Skip("run as uid 65532 for actual Go to Python SO_PEERCRED fixture")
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
	const runtime = "7777777777777777777777777777777777777777777777777777777777777777"
	const session = "8888888888888888888888888888888888888888888888888888888888888888"
	scope := map[string]any{"hostAuthorityID": strings.Repeat("4", 64),
		"authorityEpoch": strings.Repeat("5", 64), "relayID": fixture.scope.RelayID,
		"relayGeneration": fixture.scope.GenerationID}
	priorRecord := map[string]any{"wireVersion": "1", "commandRevision": "1",
		"operationID": strings.Repeat("3", 64), "desiredState": "DRAIN",
		"hostAuthorityID": scope["hostAuthorityID"], "authorityEpoch": scope["authorityEpoch"],
		"hostAuthorityHead": fixture.initial.Digest, "relayID": fixture.scope.RelayID,
		"relayGeneration": fixture.scope.GenerationID, "capacityRevision": "1",
		"policyDigest": strings.Repeat("6", 64), "runtimeInstanceID": runtime, "sessionNonce": session}
	priorRaw, _ := json.Marshal(priorRecord)
	projection := map[string]any{"schemaVersion": "1", "hostAuthorityID": scope["hostAuthorityID"],
		"authorityEpoch": scope["authorityEpoch"], "relayID": fixture.scope.RelayID,
		"relayGeneration": fixture.scope.GenerationID, "capacityRevision": "1",
		"policyDigest": strings.Repeat("6", 64), "capacityHeadDigest": strings.Repeat("a", 64)}
	projectionRaw, _ := json.Marshal(projection)
	if err := store.commitRelayCapacityProjection(t.Context(), projectionRaw, priorRaw, nil); err != nil {
		t.Fatal(err)
	}
	priorCommand, err := decodeRelayCapacityCommand(priorRaw)
	if err != nil {
		t.Fatal(err)
	}
	priorC := map[string]any{"commandRevision": "1", "commandDigest": priorCommand.digest,
		"command": priorCommand.record}
	openRecord := make(map[string]any, len(priorRecord))
	for name, value := range priorRecord {
		openRecord[name] = value
	}
	openRecord["commandRevision"] = "2"
	openRecord["operationID"] = strings.Repeat("c", 64)
	openRecord["desiredState"] = "OPEN"
	openRaw, _ := json.Marshal(openRecord)
	command, err := decodeRelayCapacityCommand(openRaw)
	if err != nil {
		t.Fatal(err)
	}
	proof, _, _, _ := testRelayCapacityProofContent(t)
	for from, to := range map[string]string{"runtimeInstanceID": "runtimeInstanceID",
		"sessionNonce": "sessionNonce", "commandRevision": "commandRevision",
		"operationID": "operationID", "hostAuthorityID": "hostAuthorityID",
		"authorityEpoch": "authorityEpoch", "relayID": "relayID",
		"relayGeneration": "relayGeneration", "capacityRevision": "capacityRevision",
		"policyDigest": "policyDigest"} {
		proof[from] = openRecord[to]
	}
	proof["commandDigest"] = command.digest
	proof["capacityHeadDigest"] = projection["capacityHeadDigest"]
	proof["anchorFRevision"] = "1"
	proof["anchorFOperation"] = fixture.initial.Operation
	proof["anchorFHead"] = fixture.initial.Digest
	proof["currentFRevision"] = "1"
	proof["currentFOperation"] = fixture.initial.Operation
	proof["currentFHead"] = fixture.initial.Digest
	encode := func(value any) string { raw, _ := json.Marshal(value); return string(raw) }
	socketPath := filepath.Join(t.TempDir(), "capacity.sock")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	process := exec.CommandContext(ctx, python, "-u", "-c", pythonQualifiedObservedHostFixture)
	process.Env = append(os.Environ(), "PYTHONPATH="+filepath.Join("..", "manager", "linux"),
		"CAPACITY_SOCKET="+socketPath, "CAPACITY_COMMAND="+encode(command.record),
		"CAPACITY_SCOPE="+encode(scope), "CAPACITY_F="+encode(map[string]any{
			"revision": "1", "operation": fixture.initial.Operation, "digest": fixture.initial.Digest}),
		"CAPACITY_S="+encode(projection), "CAPACITY_C="+encode(priorC),
		"CAPACITY_PROOF="+encode(proof))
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
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "READY" {
		t.Fatalf("Host fixture unavailable: %v %q %s", err, line, stderr.String())
	}
	client, err := newRelayCapacityNeutralClient(socketPath, key, runtime, session)
	if err != nil {
		t.Fatal(err)
	}
	host, err := newRelayCapacityObservedHost(client, store, fixture.scope)
	if err != nil {
		t.Fatal(err)
	}
	qualified, err := host.getCapacity(ctx, command, fixture.initial, projectionRaw,
		func() time.Time { return time.UnixMilli(12000) })
	if err != nil || qualified == nil || qualified.limits["maxProfiles"] != "50" {
		t.Fatalf("Go SQLite to Python qualified GET failed: %v; %s", err, stderr.String())
	}
	qualified, err = host.getCapacity(ctx, command, fixture.initial, projectionRaw,
		func() time.Time { return time.UnixMilli(12000) })
	if err != nil || qualified == nil || qualified.limits["maxProfiles"] != "50" {
		t.Fatalf("repeated GET did not obtain a new challenge: %v; %s", err, stderr.String())
	}
}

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
	if observation := read(); observation["s"] != nil || observation["c"] != nil ||
		observation["brokerBudgets"].(map[string]any)["state"] != "ABSENT" {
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
	if f, state, err := store.readRelayCapacitySchemaStateWithFullF(t.Context(), fixture.scope); err != nil ||
		f != fixture.initial || state != relayCapacitySchemaPopulated {
		t.Fatalf("populated schema snapshot: F=%+v state=%q error=%v", f, state, err)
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

func TestRelayCapacityBrokerBudgetObservationRequiresExactPairedRows(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx := t.Context()
	stream, err := relaypolicy.DeviceMailboxBrokerStreamID(fixture.scope)
	if err != nil {
		t.Fatal(err)
	}
	device := relaypolicy.DeviceMailboxBrokerBudget{StreamID: stream, MaxRecords: 10,
		MaxBytes: 8192, PayloadOverheadBytes: 512, MarkerBytes: 512}
	first := relaypolicy.FirstContactBrokerBudget{MaxEnvelopeBytes: 32, MaxReservedBytes: 32,
		MaxReservations: 1, MaxRetainedReservations: 1, Resolutions: true}
	tx, err := fixture.runtime.store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_device_mailbox_broker_budget
		(relay_id,generation_id,stream_id,max_records,max_bytes,payload_overhead_bytes,marker_bytes)
		VALUES (?,?,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID, stream,
		device.MaxRecords, device.MaxBytes, device.PayloadOverheadBytes, device.MarkerBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := readRelayCapacityBrokerBudgetObservation(ctx, tx, fixture.scope); err == nil {
		t.Fatal("partial broker budget observation accepted")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_first_contact_broker_budget
		(relay_id,generation_id,max_envelope_bytes,max_reserved_bytes,max_reservations,max_retained_reservations,resolutions)
		VALUES (?,?,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID,
		first.MaxEnvelopeBytes, first.MaxReservedBytes, first.MaxReservations,
		first.MaxRetainedReservations, first.Resolutions); err != nil {
		t.Fatal(err)
	}
	observed, err := readRelayCapacityBrokerBudgetObservation(ctx, tx, fixture.scope)
	if err != nil || observed["state"] != "PINNED" {
		t.Fatalf("paired broker budget not observed: %v, %v", observed, err)
	}
	gotDevice := observed["device"].(map[string]any)
	gotFirst := observed["firstContact"].(map[string]any)
	if gotDevice["streamID"] != stream || gotDevice["maxBytes"] != "8192" ||
		gotFirst["maxReservedBytes"] != "32" || gotFirst["resolutions"] != "1" {
		t.Fatalf("broker observation changed physical plan: %v", observed)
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
