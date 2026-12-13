//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type denyPidfdChildSetup struct {
	Socket     string
	ManagerPID int
	Binding    relayHostBinding
	Head       relayHostAuthorityHead
	Secret     string
}

// The child is an actual Go Unix transport peer; its process lifetime is
// pinned by the Manager's production RelayRuntimeProcess pidfd watcher.
func TestRelayDenyPolicyPidfdGoChild(t *testing.T) {
	if os.Getenv("PAWTALK_EAR09_PIDFD_CHILD") != "1" {
		return
	}
	if os.Geteuid() != 65532 || os.Getegid() != 65532 {
		t.Fatal("Go Relay QA peer did not run under the Compose service identity")
	}
	var setup denyPidfdChildSetup
	if err := json.NewDecoder(os.Stdin).Decode(&setup); err != nil {
		t.Fatal(err)
	}
	secretBytes, err := hex.DecodeString(setup.Secret)
	if err != nil || len(secretBytes) != 32 {
		t.Fatal("invalid child Host secret")
	}
	var secret [32]byte
	copy(secret[:], secretBytes)
	transport := relayHostUnixTransport{path: setup.Socket, peer: relayHostUnixPeer{
		pid: int32(setup.ManagerPID), uid: 0, gid: 0}}
	capability, err := queryRelayDenyPolicyCapability(t.Context(), setup.Binding, setup.Head,
		secret, time.Now, transport.exchangeDenyPolicy)
	if err != nil || !capability.Available {
		t.Fatalf("pidfd-bound Go capability rejected: %v", err)
	}
	_, _ = os.Stdout.WriteString("pidfd-ready\n")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func verifyPostResetPidfdRuntime(t *testing.T, root string, binding relayHostBinding,
	secret [32]byte, authority relayAuthorityDatabase) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Log("exact 65532:65532 pidfd qualification requires an isolated root QA container")
		return
	}
	head, err := authority.readStartupHead(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	executable, source := relayManagerPython(t)
	// The disposable QA process uses the same service identity as Compose.
	// Its executable and socket must be reachable without root privileges.
	publicDir, err := os.MkdirTemp("", "pawtalk-ear09-pidfd-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(publicDir) })
	if err := os.Chmod(publicDir, 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(publicDir, "pidfd.sock")
	if len(path) >= 100 {
		t.Fatal("pidfd socket path too long")
	}
	publicBinary := filepath.Join(publicDir, "go-relay-qa")
	binaryInput, err := os.Open(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer binaryInput.Close()
	copyFile, err := os.OpenFile(publicBinary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(copyFile, binaryInput); err != nil {
		_ = copyFile.Close()
		t.Fatal(err)
	}
	if err := copyFile.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(publicBinary, 0755); err != nil {
		t.Fatal(err)
	}
	goChild := exec.Command(publicBinary, "-test.run=^TestRelayDenyPolicyPidfdGoChild$")
	goChild.Env = append(os.Environ(), "PAWTALK_EAR09_PIDFD_CHILD=1")
	goChild.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65532, Gid: 65532}}
	goInput, err := goChild.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	goOutput, err := goChild.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var goErrors bytes.Buffer
	goChild.Stderr = &goErrors
	if err := goChild.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = goChild.Process.Kill(); _ = goChild.Wait() })
	manager := exec.Command(executable, "-B", "-I", "-c", managerDenyPostResetRuntimeFixture, source, root)
	managerInput, err := manager.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	managerOutput, err := manager.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var managerErrors bytes.Buffer
	manager.Stderr = &managerErrors
	if err := manager.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Process.Kill(); _ = manager.Wait() })
	fixture, err := json.Marshal(map[string]any{"binding": binding, "secret": hex.EncodeToString(secret[:]),
		"path": path, "expectedPeer": []int{goChild.Process.Pid, 65532, 65532},
		"trackedPID": goChild.Process.Pid})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := managerInput.Write(append(fixture, '\n')); err != nil {
		t.Fatal(err)
	}
	_ = managerInput.Close()
	ready, err := bufio.NewReader(managerOutput).ReadString('\n')
	if err != nil || ready != "ready\n" {
		t.Fatalf("pidfd Manager did not start: %q, %v, %s", ready, err, managerErrors.String())
	}
	setup, err := json.Marshal(denyPidfdChildSetup{Socket: path, ManagerPID: manager.Process.Pid,
		Binding: binding, Head: head, Secret: hex.EncodeToString(secret[:])})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := goInput.Write(append(setup, '\n')); err != nil {
		t.Fatal(err)
	}
	goReader := bufio.NewReader(goOutput)
	ready, err = goReader.ReadString('\n')
	if err != nil || ready != "pidfd-ready\n" {
		rest, _ := io.ReadAll(goReader)
		t.Fatalf("live Go peer failed: %q, %v, %s, %s, Manager: %s", ready, err, rest, goErrors.String(), managerErrors.String())
	}
	// An unrelated process cannot impersonate the pinned Go process while it lives.
	foreign := func(ctx context.Context, wire []byte) ([]byte, error) {
		child := exec.CommandContext(ctx, executable, "-B", "-I", "-c", foreignDenyHostClient, path)
		child.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65532, Gid: 65532}}
		child.Stdin = bytes.NewReader(wire)
		denied, err := child.CombinedOutput()
		if err != nil || string(denied) != "denied\n" {
			t.Fatalf("foreign signed peer was served during pidfd lifetime: %q, %v", denied, err)
		}
		return nil, errRelayHostObservationDenied
	}
	if _, err := queryRelayDenyPolicyCapability(t.Context(), binding, head, secret, time.Now, foreign); err == nil {
		t.Fatal("foreign signed peer received a pidfd-bound capability")
	}
	if after, err := authority.readStartupHead(t.Context()); err != nil || after != head {
		t.Fatalf("foreign peer changed SQL authority head: %#v %v", after, err)
	}
	if err := goChild.Process.Kill(); err != nil {
		t.Fatalf("cannot terminate pinned Go peer: %v", err)
	}
	_ = goInput.Close()
	_ = goChild.Wait()
	status, ok := goChild.ProcessState.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("pinned Go peer did not die by SIGKILL: %v, %s", goChild.ProcessState, goErrors.String())
	}
	finished := make(chan error, 1)
	go func() { finished <- manager.Wait() }()
	select {
	case err := <-finished:
		if err != nil {
			t.Fatalf("pidfd Manager failed after Go peer exit: %v, %s", err, managerErrors.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("pidfd Manager kept serving after Go process death")
	}
	connection, err := net.DialTimeout("unix", path, time.Second)
	if err == nil {
		_ = connection.Close()
		t.Fatal("stale Go PID still had a live Manager socket")
	}
}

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

func managerDenyPostResetMissingTransport(transport relayHostUnixTransport) relayHostUnixTransport {
	transport.path += ".missing"
	return transport
}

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
