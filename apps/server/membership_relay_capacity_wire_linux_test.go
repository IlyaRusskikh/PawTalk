//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const pythonNeutralCapacityFixture = `
import os, socket
from time import monotonic
from pawtalk_manager.relay_capacity_wire import NeutralCapacityWire, _read_frame, _write_frame, _signed, RESPONSE_DOMAIN
runtime='1'*64
session='2'*64
command={'wireVersion':'1','commandRevision':'1','operationID':'3'*64,'desiredState':'DRAIN',
 'hostAuthorityID':'4'*64,'authorityEpoch':'5'*64,'hostAuthorityHead':'6'*64,
 'relayID':'7'*64,'relayGeneration':'8'*64,'capacityRevision':'1','policyDigest':'9'*64,
 'runtimeInstanceID':runtime,'sessionNonce':session}
key=bytes(range(1,33))
wire=NeutralCapacityWire(key,lambda r,s,p: r==runtime and s==session and p==(1234,65532,65532),lambda c: True)
wire.publish(command)
mode=os.environ['CAPACITY_FIXTURE_MODE']
listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
listener.bind(os.environ['CAPACITY_FIXTURE_SOCKET'])
listener.listen(2)
print('ready',flush=True)
saved=None
for i in range(2 if mode in ('normal','replay') else 1):
 connection,_=listener.accept()
 with connection:
  try:
   request=_read_frame(connection,monotonic()+5)
   if mode=='replay' and saved is not None:
    response=saved
   else:
    response=wire.exchange(request,(1234,65532,65532))
    if mode=='wrongmac': response['mac']='f'*64
    if mode=='stalesession':
     response.pop('mac')
     response['sessionNonce']='e'*64
     response=_signed(response,key,RESPONSE_DOMAIN)
   saved=response
   _write_frame(connection,response,monotonic()+5)
  except (OSError,ValueError):
   pass
listener.close()
`

func startPythonNeutralCapacityFixture(t *testing.T, mode string) (*relayCapacityNeutralClient, func()) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python 3 unavailable for cross-process Linux Host fixture")
	}
	socketPath := filepath.Join(t.TempDir(), "capacity.sock")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	command := exec.CommandContext(ctx, python, "-u", "-c", pythonNeutralCapacityFixture)
	command.Env = append(os.Environ(),
		"PYTHONPATH="+filepath.Join("..", "manager", "linux"),
		"CAPACITY_FIXTURE_MODE="+mode,
		"CAPACITY_FIXTURE_SOCKET="+socketPath)
	stdout, err := command.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	ready := make(chan string, 1)
	go func() { line, _ := bufio.NewReader(stdout).ReadString('\n'); ready <- line }()
	select {
	case line := <-ready:
		if line != "ready\n" {
			cancel()
			t.Fatalf("Python Host fixture failed: %s", stderr.String())
		}
	case <-ctx.Done():
		cancel()
		t.Fatalf("Python Host fixture timed out: %s", stderr.String())
	}
	var key [32]byte
	for index := range key {
		key[index] = byte(index + 1)
	}
	client, err := newRelayCapacityNeutralClient(socketPath, key, strings.Repeat("1", 64), strings.Repeat("2", 64))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	return client, func() {
		cancel()
		_ = command.Wait()
	}
}

func TestRelayCapacityNeutralPythonHostPollAckAndLoss(t *testing.T) {
	client, stop := startPythonNeutralCapacityFixture(t, "normal")
	defer stop()
	command, err := client.poll(t.Context())
	if err != nil || command == nil || command.digest != "332adc3a11c4f3a36b3cc5a62024e4865ac874f0c7b80031529867c465199664" {
		t.Fatalf("Python Host poll disagreed with Go C: %v", err)
	}
	if err := client.acknowledgeDrained(t.Context(), command); err != nil {
		t.Fatalf("Python Host DRAINED acknowledgment: %v", err)
	}
	// The Host fixture closes after ACK. A missing Host must fail closed.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(client.socket); errors.Is(err, os.ErrNotExist) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := client.poll(t.Context()); err == nil {
		t.Fatal("Host loss was accepted as an idle/authorized response")
	}
}

func TestRelayCapacityComposePeerAcceptsRootWithNonzeroPID(t *testing.T) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("requires a root Host fixture")
	}
	client, stop := startPythonNeutralCapacityFixture(t, "normal")
	defer stop()
	client.composeHost = true
	command, err := client.poll(t.Context())
	if err != nil || command == nil {
		t.Fatalf("real root Host peer was refused by capacity client: %v", err)
	}
	if err := client.acknowledgeDrained(t.Context(), command); err != nil {
		t.Fatalf("root Host peer was refused during acknowledgment: %v", err)
	}
}

func TestRelayCapacityNeutralRejectsPythonHostTampering(t *testing.T) {
	for _, mode := range []string{"wrongmac", "wrongmacrequest", "stalesession", "stalesessionrequest", "replay"} {
		t.Run(mode, func(t *testing.T) {
			client, stop := startPythonNeutralCapacityFixture(t, mode)
			defer stop()
			if mode == "stalesessionrequest" {
				client.session = strings.Repeat("e", 64)
			}
			if mode == "wrongmacrequest" {
				client.key[0] ^= 0x01
			}
			if mode == "replay" {
				if _, err := client.poll(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := client.poll(t.Context()); err == nil {
				t.Fatal("invalid Host response was accepted")
			}
		})
	}
}

func TestRelayCapacityNeutralRejectsWrongSessionBeforeDial(t *testing.T) {
	var key [32]byte
	key[0] = 1
	if _, err := newRelayCapacityNeutralClient("/tmp/capacity.sock", key, strings.Repeat("1", 64), relayCapacityZeroDigest); err == nil {
		t.Fatal("zero Host session was accepted")
	}
}

func TestRelayCapacityNeutralGetCapacityProofBinding(t *testing.T) {
	for _, mode := range []string{"valid", "proof digest", "response digest", "proof nonce", "extra proof", "old proof", "unsigned proof"} {
		t.Run(mode, func(t *testing.T) {
			proof, command, _, prior := testRelayCapacityProofContent(t)
			localF := relayHostAuthorityHead{Revision: 3,
				Operation: proof["currentFOperation"].(string), Digest: proof["currentFHead"].(string)}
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
			client, err := newRelayCapacityNeutralClient(path, key,
				relayCapacityString(command.record, "runtimeInstanceID"),
				relayCapacityString(command.record, "sessionNonce"))
			if err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			go func() {
				connection, err := listener.Accept()
				if err != nil {
					result <- err
					return
				}
				defer connection.Close()
				var header [4]byte
				if _, err = io.ReadFull(connection, header[:]); err != nil {
					result <- err
					return
				}
				body := make([]byte, binary.BigEndian.Uint32(header[:]))
				if _, err = io.ReadFull(connection, body); err != nil {
					result <- err
					return
				}
				request, err := decodeRelayCapacityRecord(body)
				if err != nil || relayCapacityString(request, "kind") != "GET_CAPACITY" ||
					relayCapacityString(request, "commandDigest") != command.digest ||
					relayCapacityString(request, "commandRevision") != relayCapacityString(command.record, "commandRevision") ||
					relayCapacityString(request, "operationID") != relayCapacityString(command.record, "operationID") ||
					relayCapacityString(request, "state") != "OPEN" {
					result <- errRelayCapacityNeutral
					return
				}
				proof["requestNonce"] = request["requestNonce"]
				switch mode {
				case "proof digest":
					proof["commandDigest"] = strings.Repeat("d", 64)
				case "proof nonce":
					proof["requestNonce"] = strings.Repeat("d", 64)
				case "extra proof":
					proof["extra"] = "unexpected"
				case "old proof":
					proof["expiresAtMS"] = "12000"
				}
				response := map[string]any{
					"wireVersion": "1", "kind": "PROOF", "runtimeInstanceID": client.runtime,
					"requestNonce": request["requestNonce"], "sessionNonce": client.session,
					"commandRevision": command.record["commandRevision"], "commandDigest": command.digest,
					"operationID": command.record["operationID"], "state": "OPEN",
					"command": map[string]any{}, "proof": proof,
				}
				if mode == "response digest" {
					response["commandDigest"] = strings.Repeat("d", 64)
				}
				signed, err := relayCapacityNeutralSigned(response, key, relayCapacityNeutralResponseDomain)
				if err != nil {
					result <- err
					return
				}
				if mode == "unsigned proof" {
					proof["policyDigest"] = strings.Repeat("d", 64)
				}
				raw, err := json.Marshal(signed)
				if err == nil {
					frame := binary.BigEndian.AppendUint32(nil, uint32(len(raw)))
					_, err = connection.Write(append(frame, raw...))
				}
				result <- err
			}()
			qualified, err := client.getCapacity(t.Context(), command, localF, prior,
				func() time.Time { return time.UnixMilli(12000) })
			if mode == "valid" {
				if err != nil || qualified == nil {
					t.Fatalf("valid proof rejected: %v", err)
				}
			} else if err == nil {
				t.Fatal("tampered or expired proof accepted")
			}
			if sendErr := <-result; sendErr != nil {
				t.Fatalf("fixture failed: %v", sendErr)
			}
		})
	}
}

func TestRelayCapacityNeutralOperatorPlanRejectsTampering(t *testing.T) {
	for _, mode := range []string{"valid", "preview valid", "preview old digest", "preview without gallery",
		"plan digest", "budget", "policy digest", "extra field"} {
		t.Run(mode, func(t *testing.T) {
			record, command, _, _ := testRelayCapacityProofContent(t)
			record["minimumRelayCapacityProtocol"] = "2"
			proof := &relayCapacityProofContent{record: record, limits: record["limits"].(map[string]any)}
			plan, _ := testRelayCapacityOperatorPlan()
			budgets := map[string]any{"state": "PINNED", "device": map[string]any{"streamID": "PAWTALK_MAILBOX_" + strings.Repeat("a", 64), "maxRecords": "1", "maxBytes": "2", "payloadOverheadBytes": "1", "markerBytes": "1"}, "firstContact": map[string]any{"maxEnvelopeBytes": "1", "maxReservedBytes": "2", "maxReservations": "1", "maxRetainedReservations": "0", "resolutions": "1"}}
			budgetRaw, _ := json.Marshal(budgets)
			plan["brokerBudgetDigest"] = relayCapacityDigest("pawtalk/relay-capacity/broker-budget/v1", budgetRaw)
			observation := map[string]any{"scope": map[string]any{}, "f": map[string]any{}, "s": map[string]any{}, "c": map[string]any{}, "brokerBudgets": budgets}
			if mode == "budget" {
				budgets["state"] = "ABSENT"
			}
			if mode == "extra field" {
				plan["unapproved"] = "1"
			}
			if strings.HasPrefix(mode, "preview ") {
				plan["directConsent"].(map[string]any)["filePreviewCapability"] = "1"
				if mode == "preview without gallery" {
					plan["directConsent"].(map[string]any)["fileGalleryCapability"] = "0"
				}
			}
			var key [32]byte
			key[0] = 7
			path := filepath.Join(t.TempDir(), "capacity.sock")
			listener, err := net.Listen("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			client, err := newRelayCapacityNeutralClient(path, key, relayCapacityString(command.record, "runtimeInstanceID"), relayCapacityString(command.record, "sessionNonce"))
			if err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			go func() {
				connection, e := listener.Accept()
				if e != nil {
					result <- e
					return
				}
				defer connection.Close()
				var header [4]byte
				if _, e = io.ReadFull(connection, header[:]); e != nil {
					result <- e
					return
				}
				body := make([]byte, binary.BigEndian.Uint32(header[:]))
				if _, e = io.ReadFull(connection, body); e != nil {
					result <- e
					return
				}
				request, e := decodeRelayCapacityRecord(body)
				if e != nil || relayCapacityString(request, "kind") != "GET_OPERATOR_PLAN" {
					result <- errRelayCapacityNeutral
					return
				}
				planRaw, _ := json.Marshal(plan)
				planDigest := relayCapacityDigest(relayCapacityOperatorPlanDomain(plan), planRaw)
				if mode == "preview old digest" {
					planDigest = relayCapacityDigest("pawtalk/relay-capacity/operator-plan/v1", planRaw)
				}
				policyDigest := relayCapacityString(proof.record, "policyDigest")
				if mode == "plan digest" {
					planDigest = strings.Repeat("c", 64)
				}
				if mode == "policy digest" {
					policyDigest = strings.Repeat("d", 64)
				}
				response := map[string]any{"wireVersion": "1", "kind": "OPERATOR_PLAN", "runtimeInstanceID": client.runtime, "requestNonce": request["requestNonce"], "commandRevision": command.record["commandRevision"], "commandDigest": command.digest, "sessionNonce": client.session, "operationID": command.record["operationID"], "state": "OPEN", "command": map[string]any{}, "operatorPlan": plan, "operatorPlanDigest": planDigest, "policyDigest": policyDigest}
				signed, e := relayCapacityNeutralSigned(response, key, relayCapacityNeutralResponseDomain)
				if e == nil {
					var raw []byte
					raw, e = json.Marshal(signed)
					if e == nil {
						frame := binary.BigEndian.AppendUint32(nil, uint32(len(raw)))
						_, e = connection.Write(append(frame, raw...))
					}
				}
				result <- e
			}()
			_, err = client.getOperatorPlan(t.Context(), command, proof, strings.Repeat("e", 64), observation)
			if (mode == "valid" || mode == "preview valid") && err != nil {
				t.Fatalf("valid plan rejected: %v", err)
			}
			if mode != "valid" && mode != "preview valid" && err == nil {
				t.Fatal("tampered plan accepted")
			}
			if e := <-result; e != nil {
				t.Fatalf("fixture: %v", e)
			}
		})
	}
}

func TestRelayCapacityNeutralIntakePauseRequiresCurrentExactHeads(t *testing.T) {
	for _, foreign := range []bool{false, true} {
		t.Run(map[bool]string{false: "current", true: "foreign C"}[foreign], func(t *testing.T) {
			_, command, _, _ := testRelayCapacityProofContent(t)
			observation := map[string]any{"scope": map[string]any{},
				"f":             map[string]any{"digest": command.record["hostAuthorityHead"]},
				"s":             map[string]any{"capacityHeadDigest": strings.Repeat("a", 64), "policyDigest": command.record["policyDigest"]},
				"c":             map[string]any{"commandDigest": command.digest},
				"brokerBudgets": map[string]any{"state": "PINNED"}}
			var key [32]byte
			key[0] = 7
			listener, err := net.Listen("unix", filepath.Join(t.TempDir(), "capacity.sock"))
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			client, err := newRelayCapacityNeutralClient(listener.Addr().String(), key,
				relayCapacityString(command.record, "runtimeInstanceID"), relayCapacityString(command.record, "sessionNonce"))
			if err != nil {
				t.Fatal(err)
			}
			serverDone := make(chan error, 1)
			go func() {
				connection, e := listener.Accept()
				if e != nil {
					serverDone <- e
					return
				}
				defer connection.Close()
				var header [4]byte
				if _, e = io.ReadFull(connection, header[:]); e != nil {
					serverDone <- e
					return
				}
				body := make([]byte, binary.BigEndian.Uint32(header[:]))
				if _, e = io.ReadFull(connection, body); e != nil {
					serverDone <- e
					return
				}
				request, e := decodeRelayCapacityRecord(body)
				if e != nil || relayCapacityString(request, "kind") != "GET_INTAKE_PAUSE" {
					serverDone <- errRelayCapacityNeutral
					return
				}
				cDigest := command.digest
				if foreign {
					cDigest = strings.Repeat("b", 64)
				}
				response := map[string]any{"wireVersion": "1", "kind": "INTAKE_PAUSE", "runtimeInstanceID": client.runtime,
					"requestNonce": request["requestNonce"], "commandRevision": command.record["commandRevision"],
					"commandDigest": command.digest, "sessionNonce": client.session, "operationID": command.record["operationID"],
					"state": "OPEN", "command": map[string]any{}, "pausedIngress": "1",
					"fDigest": command.record["hostAuthorityHead"], "sDigest": strings.Repeat("a", 64),
					"cDigest": cDigest, "policyDigest": command.record["policyDigest"]}
				signed, e := relayCapacityNeutralSigned(response, key, relayCapacityNeutralResponseDomain)
				if e == nil {
					var raw []byte
					raw, e = json.Marshal(signed)
					if e == nil {
						_, e = connection.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(raw))), raw...))
					}
				}
				serverDone <- e
			}()
			err = client.getIntakePause(t.Context(), command, strings.Repeat("e", 64), observation)
			if (err != nil) != foreign {
				t.Fatalf("pause attestation result: %v, foreign %v", err, foreign)
			}
			if e := <-serverDone; e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestRelayCapacityNeutralGetCapacityRequiresLocalFullF(t *testing.T) {
	proof, command, _, _ := testRelayCapacityProofContent(t)
	var key [32]byte
	key[0] = 1
	client, err := newRelayCapacityNeutralClient("/no/Host/socket", key,
		relayCapacityString(command.record, "runtimeInstanceID"),
		relayCapacityString(command.record, "sessionNonce"))
	if err != nil {
		t.Fatal(err)
	}
	localF := relayHostAuthorityHead{Revision: 3,
		Operation: proof["currentFOperation"].(string), Digest: proof["currentFHead"].(string)}
	localF.Operation = strings.Repeat("d", 64)
	if _, err := client.getCapacity(t.Context(), command, localF, nil, time.Now); err == nil {
		t.Fatal("mismatched local F was accepted before Host exchange")
	}
}

// Synthetic cross-process interoperability fixture. The pinned Server C/S
// predicates model exact durable observations; they do not prove installed
// Host peer identity or an actual Community process lifetime.
const pythonNeutralCapacityProofFixture = `
import json, os, socket
from time import monotonic
from manager_relay_capacity_proof_test import CapacityProofTest, KEY, RUNTIME, SESSION, PROJECT, F
from pawtalk_manager.relay_capacity_observation import CapacityObservationCache
from pawtalk_manager.relay_capacity_proof import make_capacity_proof
from pawtalk_manager.relay_capacity_wire import NeutralCapacityWire, _read_frame, _write_frame
fixture=CapacityProofTest()
fixture.setUp()
fixture.issue()
scope={name:fixture.command[name] for name in ('hostAuthorityID','authorityEpoch','relayID','relayGeneration')}
cache=CapacityObservationCache(lambda:scope)
channel=NeutralCapacityWire(KEY,
 lambda runtime,session,peer: (runtime,session,peer)==(RUNTIME,SESSION,(1234,65532,65532)),
 lambda command: True,
 lambda command,nonce,peer,predicates: make_capacity_proof(
  fixture.store,fixture.anchors,fixture.floor,PROJECT,command,nonce,peer,
  lambda _c,_p: True,predicates[0],
  lambda: {'hostAuthorityID':fixture.command['hostAuthorityID'],
           'authorityEpoch':fixture.command['authorityEpoch']},fixture.commands,
  predicates[1],predicates[2],clock_ms=lambda:12000),
 observation_cache=cache)
channel.publish(fixture.command)
listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
listener.bind(os.environ['CAPACITY_FIXTURE_SOCKET'])
listener.listen(2)
print(json.dumps(fixture.command,sort_keys=True,separators=(',',':')),flush=True)
for _ in range(2):
 connection,_=listener.accept()
 with connection:
  request=_read_frame(connection,monotonic()+5)
  try:
   response=channel.exchange(request,(1234,65532,65532))
   _write_frame(connection,response,monotonic()+5)
  except Exception as error:
   if request['kind'] != 'GET_CAPACITY': raise
   print('DENIED_NULL',type(error).__name__,str(error),flush=True)
listener.close()
fixture.doCleanups()
`

func TestRelayCapacityNeutralPythonHostGetCapacity(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python 3 unavailable for cross-process Linux Host fixture")
	}
	socketPath := filepath.Join(t.TempDir(), "capacity.sock")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	process := exec.CommandContext(ctx, python, "-u", "-c", pythonNeutralCapacityProofFixture)
	process.Env = append(os.Environ(),
		"PYTHONPATH="+filepath.Join("..", "manager", "linux")+":"+filepath.Join("..", "manager", "tests"),
		"CAPACITY_FIXTURE_SOCKET="+socketPath)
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
	ready := make(chan string, 1)
	reader := bufio.NewReader(stdout)
	go func() { line, _ := reader.ReadString('\n'); ready <- line }()
	var line string
	select {
	case line = <-ready:
	case <-ctx.Done():
		t.Fatalf("Python Host proof fixture timed out: %s", stderr.String())
	}
	command, err := decodeRelayCapacityCommand([]byte(strings.TrimSpace(line)))
	if err != nil {
		t.Fatalf("Python Host C differs from Go: %v; %s", err, stderr.String())
	}
	var key [32]byte
	for index := range key {
		key[index] = byte(index + 1)
	}
	client, err := newRelayCapacityNeutralClient(socketPath, key,
		relayCapacityString(command.record, "runtimeInstanceID"),
		relayCapacityString(command.record, "sessionNonce"))
	if err != nil {
		t.Fatal(err)
	}
	localF := relayHostAuthorityHead{Revision: 7, Operation: strings.Repeat("6", 64), Digest: strings.Repeat("3", 64)}
	challenge, err := client.exchange(t.Context(), map[string]any{
		"kind": "OBSERVE_CHALLENGE", "commandRevision": "0", "commandDigest": relayCapacityZeroDigest,
		"operationID": relayCapacityZeroDigest, "state": "NONE",
	})
	if err != nil || relayCapacityString(challenge, "kind") != "CHALLENGE" {
		t.Fatalf("Python Host challenge failed: %v; %s", err, stderr.String())
	}
	observation := map[string]any{
		"scope": challenge["observationScope"],
		"f":     map[string]any{"revision": "7", "operation": localF.Operation, "digest": localF.Digest},
		"s":     nil, "c": nil, "brokerBudgets": map[string]any{"state": "ABSENT"},
	}
	proof, err := client.getCapacityWithObservation(t.Context(), command, localF, nil,
		func() time.Time { return time.UnixMilli(12000) },
		relayCapacityString(challenge, "observationNonce"), observation)
	if err == nil || proof != nil {
		t.Fatal("GET accepted missing S/C before witnessed first genesis")
	}
	denied := make(chan string, 1)
	go func() { line, _ := reader.ReadString('\n'); denied <- line }()
	select {
	case line = <-denied:
		if !strings.HasPrefix(line, "DENIED_NULL CapacityWireError First Server projection is not witnessed") {
			t.Fatalf("Python Host denied for an unexpected reason: %q; %s", line, stderr.String())
		}
	case <-ctx.Done():
		t.Fatalf("Python Host did not acknowledge null S/C denial: %s", stderr.String())
	}
}

func TestRelayCapacityNeutralMountKeyIsSeparateAndProtected(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("Host-owned Linux mount fixture requires root")
	}
	mount := filepath.Join(t.TempDir(), "capacity")
	if err := os.Mkdir(mount, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(mount, 0, 65532); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(mount, "runtime.key")
	key := make([]byte, 32)
	for index := range key {
		key[index] = byte(index + 1)
	}
	if err := os.WriteFile(keyPath, key, 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(keyPath, 0, 65532); err != nil {
		t.Fatal(err)
	}
	endpoint := filepath.Join(mount, "capacity.sock")
	listener, err := net.Listen("unix", endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Chown(endpoint, 0, 65532); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(endpoint, 0660); err != nil {
		t.Fatal(err)
	}
	runtime, session := strings.Repeat("1", 64), strings.Repeat("2", 64)
	client, err := loadRelayCapacityNeutralClient(mount, runtime, session)
	if err != nil || client.socket != endpoint || client.key[0] != 1 {
		t.Fatalf("protected transport mount refused: %v", err)
	}
	if err := os.Chmod(keyPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRelayCapacityNeutralClient(mount, runtime, session); err == nil {
		t.Fatal("world-readable transport key was accepted")
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(endpoint, keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRelayCapacityNeutralClient(mount, runtime, session); err == nil {
		t.Fatal("symlinked transport key was accepted")
	}
}
