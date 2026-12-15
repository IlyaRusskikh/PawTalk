//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const pythonCapacitySchemaPeerFixture = `
import os,socket,struct,sys
from pathlib import Path
from time import monotonic
from pawtalk_manager.config import lock
from pawtalk_manager.relay_capacity_identity import CapacityHostIdentity
from pawtalk_manager.relay_capacity_schema_journal import CapacitySchemaJournal
from pawtalk_manager.relay_capacity_wire import NeutralCapacityWire,_read_frame,_write_frame
control=Path(os.environ['SCHEMA_CONTROL'])
control.mkdir(mode=0o700)
identity=CapacityHostIdentity.initialize(control,'pawtalk-'+'a'*12)
journal=CapacitySchemaJournal(control,'pawtalk-'+'a'*12,identity)
runtime='7'*64
session='8'*64
peer=(os.getppid(),65532,65532)
relay=os.environ['SCHEMA_RELAY']
generation=os.environ['SCHEMA_GENERATION']
f={'revision':'1','operation':os.environ['SCHEMA_F_OPERATION'],'digest':os.environ['SCHEMA_F_DIGEST']}
def provider(request,candidate):
 if candidate!=peer: raise ValueError('foreign peer')
 with lock(control/'operation.lock',timeout=5):
  if request['kind']=='SCHEMA_PREPARE':
   return journal.prepare_locked(relay,generation,request['operationID'],runtime,session,f,
    verified_current_f=lambda record: record['fRevision']==f['revision'] and record['fDigest']==f['digest'],
    verified_schema_absent=lambda record: request['state']=='ABSENT')
  records=journal._records_locked()
  if len(records)!=1 or records[0]['recordDigest']!=request['preparedDigest']:
   raise ValueError('foreign prepared intent')
  return journal.confirm_locked(records[0],verified_current_f=lambda record: record['fDigest']==f['digest'],
   verified_schema_empty=lambda record: request['state']=='EMPTY')
channel=NeutralCapacityWire(bytes(range(1,33)),
 lambda current,nonce,candidate:(current,nonce,candidate)==(runtime,session,peer),
 lambda command:False,schema_provider=provider)
listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
listener.bind(os.environ['SCHEMA_SOCKET'])
listener.listen(2)
print('READY',flush=True)
for index in range(2):
 connection,_=listener.accept()
 with connection:
  try:
   deadline=monotonic()+5
   actual=struct.unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
   _write_frame(connection,channel.exchange(_read_frame(connection,deadline),actual),deadline)
  except Exception as error:
   print('DENIED',index,type(error).__name__,str(error),file=sys.stderr,flush=True)
print(journal.read()[-1]['phase'],flush=True)
listener.close()
`

func TestRelayCapacitySchemaActualGoPythonIntentAndOneUse(t *testing.T) {
	if os.Geteuid() != 65532 {
		t.Skip("run as uid 65532 for actual Linux SO_PEERCRED fixture")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python 3 unavailable")
	}
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	store := fixture.runtime.store
	for _, setting := range []string{`PRAGMA journal_mode=WAL`, `PRAGMA synchronous=FULL`} {
		if _, err := store.db.ExecContext(t.Context(), setting); err != nil {
			t.Fatal(err)
		}
	}
	var key [32]byte
	for index := range key {
		key[index] = byte(index + 1)
	}
	root := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	process := exec.CommandContext(ctx, python, "-u", "-c", pythonCapacitySchemaPeerFixture)
	process.Env = append(os.Environ(),
		"PYTHONPATH="+filepath.Join("..", "manager", "linux"),
		"SCHEMA_CONTROL="+filepath.Join(root, "control"),
		"SCHEMA_SOCKET="+filepath.Join(root, "capacity.sock"),
		"SCHEMA_RELAY="+fixture.scope.RelayID,
		"SCHEMA_GENERATION="+fixture.scope.GenerationID,
		"SCHEMA_F_OPERATION="+fixture.initial.Operation,
		"SCHEMA_F_DIGEST="+fixture.initial.Digest)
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
		t.Fatalf("Host schema fixture did not start: %q, %v, %s", line, err, stderr.String())
	}
	client, err := newRelayCapacityNeutralClient(filepath.Join(root, "capacity.sock"), key,
		strings.Repeat("7", 64), strings.Repeat("8", 64))
	if err != nil {
		t.Fatal(err)
	}
	permit, err := client.prepareSchema(ctx, store, fixture.scope)
	if err != nil {
		t.Fatalf("first schema intent failed: %v; %s", err, stderr.String())
	}
	if err := client.confirmSchema(ctx, store, permit); !errors.Is(err, errRelayCapacityNeutral) {
		t.Fatalf("confirmed schema before writer commit: %v", err)
	}
	foreignStore := &membershipStore{db: store.db, now: store.now}
	if err := foreignStore.consumeSchemaPermit(ctx, permit); !errors.Is(err, errRelayCapacityProjection) {
		t.Fatalf("foreign store consumed schema permit: %v", err)
	}
	if err := store.consumeSchemaPermit(ctx, permit); err != nil {
		t.Fatalf("empty table creation failed: %v", err)
	}
	if err := store.consumeSchemaPermit(ctx, permit); !errors.Is(err, errRelayCapacityProjection) {
		t.Fatalf("reused schema permit: %v", err)
	}
	if err := client.confirmSchema(ctx, foreignStore, permit); !errors.Is(err, errRelayCapacityNeutral) {
		t.Fatalf("foreign store confirmed schema permit: %v", err)
	}
	if err := client.confirmSchema(ctx, store, permit); err != nil {
		t.Fatalf("Host schema confirmation failed: %v; %s", err, stderr.String())
	}
	if line, err := reader.ReadString('\n'); err != nil || strings.TrimSpace(line) != "SCHEMA_CONFIRMED" {
		t.Fatalf("Host did not retain confirmed schema intent: %q, %v; %s", line, err, stderr.String())
	}
	if f, state, err := store.readRelayCapacitySchemaStateWithFullF(ctx, fixture.scope); err != nil ||
		f != fixture.initial || state != relayCapacitySchemaEmpty {
		t.Fatalf("unexpected first Server schema state: F=%+v state=%q error=%v", f, state, err)
	}
}
