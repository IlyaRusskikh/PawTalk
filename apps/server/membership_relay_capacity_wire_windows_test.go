package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const capacityFixtureRoot = "PAWTALK_TEST_CAPACITY_WIRE_ROOT"
const capacityFixtureManagerPID = "PAWTALK_TEST_CAPACITY_WIRE_MANAGER_PID"

func capacityFixtureWait(t *testing.T, path string) {
	t.Helper()
	for i := 0; i < 250; i++ {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("fixture state did not appear: %s", filepath.Base(path))
}

func TestRelayWindowsCapacityClientFixture(t *testing.T) {
	root := os.Getenv(capacityFixtureRoot)
	if root == "" {
		return
	}
	owner, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	service, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatal(err)
	}
	parentPID, err := strconv.ParseUint(os.Getenv(capacityFixtureManagerPID), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ready"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	path := relayWindowsCapacityDiscoveryPath(root)
	capacityFixtureWait(t, path)
	discovery, err := openRelayWindowsCapacityDiscoveryForIdentity(path, owner.User.Sid, service, uint32(os.Getpid()))
	if err != nil || discovery.runtimeID == "" {
		t.Fatalf("read exact discovery: %v", err)
	}
	defer discovery.close()
	manager, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION,
		false, uint32(parentPID))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(manager)
	transport, err := relayWindowsTransportForProcess(discovery.pipeName, manager, owner.User.Sid)
	if err != nil {
		t.Fatal(err)
	}
	client := &relayWindowsCapacityClient{discovery: discovery, transport: transport, service: service}
	defer client.close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	response, err := client.exchangeFrame(ctx, []byte("probe"))
	if err != nil || string(response) != "ack" {
		t.Fatalf("exact Host exchange = %q, %v", response, err)
	}
	if err := os.WriteFile(filepath.Join(root, "first"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	capacityFixtureWait(t, filepath.Join(root, "host-closed"))
	if _, err := client.exchangeFrame(ctx, []byte("stale")); err == nil {
		t.Fatal("exited Host pipe accepted stale exchange")
	}
	if err := os.WriteFile(filepath.Join(root, "second"), nil, 0600); err != nil {
		t.Fatal(err)
	}
}

func capacityFixtureDiscovery(t *testing.T, path string, owner, reader *windows.SID,
	serverPID uint32, pipe, nonce string, extra string) {
	t.Helper()
	descriptor, err := windows.SecurityDescriptorFromString("O:" + owner.String() +
		"D:P(A;;FA;;;" + owner.String() + ")(A;;FR;;;" + reader.String() + ")" + extra)
	if err != nil {
		t.Fatal(err)
	}
	security := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	handle, err := windows.CreateFile(windows.StringToUTF16Ptr(path), windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, &security,
		windows.CREATE_NEW, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(struct {
		SchemaVersion     string `json:"schemaVersion"`
		ServerPID         string `json:"serverPID"`
		PipeName          string `json:"pipeName"`
		RuntimeInstanceID string `json:"runtimeInstanceID"`
	}{"1", strconv.FormatUint(uint64(serverPID), 10), pipe, nonce})
	if err != nil {
		t.Fatal(err)
	}
	var written uint32
	if err := windows.WriteFile(handle, body, &written, nil); err != nil || written != uint32(len(body)) {
		t.Fatalf("write discovery: %v", err)
	}
	if err := windows.FlushFileBuffers(handle); err != nil {
		t.Fatal(err)
	}
	if err := windows.CloseHandle(handle); err != nil {
		t.Fatal(err)
	}
}

func TestRelayWindowsCapacityDiscoveryAndHostPipeNative(t *testing.T) {
	root := t.TempDir()
	path := relayWindowsCapacityDiscoveryPath(root)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	owner, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	service, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatal(err)
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	name := relayWindowsPipePrefix + hex.EncodeToString(nonce[:])
	pipeACL, err := windows.SecurityDescriptorFromString("O:" + owner.User.Sid.String() +
		"D:P(A;;GA;;;" + owner.User.Sid.String() + ")(A;;0x00120183;;;" + service.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	security := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: pipeACL}
	pipe, err := windows.CreateNamedPipe(windows.StringToUTF16Ptr(name),
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_REJECT_REMOTE_CLIENTS,
		1, 4100, 4100, 1000, &security)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(pipe)
	if !relayWindowsCapacityTwoACE(pipe, owner.User.Sid, service,
		windows.STANDARD_RIGHTS_REQUIRED|windows.SYNCHRONIZE|0x1ff, 0x00120183, true) {
		t.Fatal("created Host pipe did not retain the exact DACL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRelayWindowsCapacityClientFixture$")
	child.Env = append(os.Environ(), capacityFixtureRoot+"="+root,
		capacityFixtureManagerPID+"="+strconv.Itoa(os.Getpid()))
	child.Stdout, child.Stderr = os.Stdout, os.Stderr
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if child.ProcessState == nil {
			cancel()
			_ = child.Wait()
		}
	}()
	capacityFixtureWait(t, filepath.Join(root, "ready"))
	capacityFixtureDiscovery(t, path, owner.User.Sid, service, uint32(child.Process.Pid), name,
		hex.EncodeToString(append(nonce[:], nonce[:]...)), "")
	if _, err := openRelayWindowsCapacityDiscoveryForIdentity(path, owner.User.Sid, service, uint32(os.Getpid())); err == nil {
		t.Fatal("discovery admitted a foreign Server PID")
	}
	served := make(chan error, 1)
	go func() {
		err := windows.ConnectNamedPipe(pipe, nil)
		if err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			served <- err
			return
		}
		var frame [64]byte
		var read uint32
		if err := windows.ReadFile(pipe, frame[:], &read, nil); err != nil || read != 9 ||
			binary.BigEndian.Uint32(frame[:4]) != 5 || string(frame[4:read]) != "probe" {
			served <- errRelayWindowsCapacityWire
			return
		}
		reply := binary.BigEndian.AppendUint32(nil, 3)
		reply = append(reply, "ack"...)
		var written uint32
		if err := windows.WriteFile(pipe, reply, &written, nil); err != nil || written != uint32(len(reply)) {
			served <- errRelayWindowsCapacityWire
			return
		}
		_ = windows.ReadFile(pipe, frame[:1], &read, nil)
		served <- nil
	}()
	capacityFixtureWait(t, filepath.Join(root, "first"))
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	if err := windows.CloseHandle(pipe); err != nil {
		t.Fatal(err)
	}
	pipe = 0
	if err := os.WriteFile(filepath.Join(root, "host-closed"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	capacityFixtureWait(t, filepath.Join(root, "second"))
	if err := child.Wait(); err != nil {
		t.Fatal(err)
	}
}

func TestRelayWindowsCapacityDiscoveryRejectsFileReplayAndExtraACL(t *testing.T) {
	root := t.TempDir()
	path := relayWindowsCapacityDiscoveryPath(root)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	owner, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	service, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatal(err)
	}
	pipe := relayWindowsPipePrefix + strings.Repeat("a", 32)
	capacityFixtureDiscovery(t, path, owner.User.Sid, service, uint32(os.Getpid()), pipe,
		strings.Repeat("b", 64), "")
	discovery, err := openRelayWindowsCapacityDiscoveryForIdentity(path, owner.User.Sid, service, uint32(os.Getpid()))
	if err != nil || !discovery.current() {
		t.Fatalf("initial exact discovery: %v", err)
	}
	defer discovery.close()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	modified := bytes.Replace(body, []byte(strings.Repeat("b", 64)), []byte(strings.Repeat("c", 64)), 1)
	if err := os.WriteFile(path, modified, 0600); err != nil {
		t.Fatal(err)
	}
	if discovery.current() {
		t.Fatal("retained discovery accepted changed runtime nonce in the same file")
	}
	if err := os.WriteFile(path, append([]byte(`{"schemaVersion":"1",`), body[1:]...), 0600); err != nil {
		t.Fatal(err)
	}
	if opened, err := openRelayWindowsCapacityDiscoveryForIdentity(path, owner.User.Sid, service, uint32(os.Getpid())); err == nil {
		opened.close()
		t.Fatal("duplicate JSON field was accepted")
	}
	discovery.close()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	everyone, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatal(err)
	}
	capacityFixtureDiscovery(t, path, owner.User.Sid, service, uint32(os.Getpid()), pipe,
		strings.Repeat("b", 64), "(A;;FR;;;"+everyone.String()+")")
	if opened, err := openRelayWindowsCapacityDiscoveryForIdentity(path, owner.User.Sid, service, uint32(os.Getpid())); err == nil {
		opened.close()
		t.Fatal("discovery with an extra reader ACE was accepted")
	}
}
