//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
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
