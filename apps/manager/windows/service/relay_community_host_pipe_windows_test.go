package main

import (
	"context"
	"encoding/binary"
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

const communityHostPipeFixtureRoot = "PAWTALK_TEST_COMMUNITY_HOST_PIPE_ROOT"
const communityHostDiscoveryFixturePath = "PAWTALK_TEST_COMMUNITY_HOST_DISCOVERY_PATH"

func TestWindowsRelayCommunityHostPipePeerFixture(t *testing.T) {
	root := os.Getenv(communityHostPipeFixtureRoot)
	if root == "" {
		return
	}
	if err := os.WriteFile(filepath.Join(root, "ready"), nil, 0600); err != nil {
		os.Exit(2)
	}
	var name []byte
	var runtimeID string
	for i := 0; i < 500; i++ {
		var err error
		if discovery := os.Getenv(communityHostDiscoveryFixturePath); discovery != "" {
			if _, ready := os.Stat(filepath.Join(root, "allow-discovery")); ready != nil {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			var body []byte
			body, err = os.ReadFile(discovery)
			if err == nil {
				var record struct {
					SchemaVersion     string `json:"schemaVersion"`
					ServerPID         string `json:"serverPID"`
					PipeName          string `json:"pipeName"`
					RuntimeInstanceID string `json:"runtimeInstanceID"`
				}
				if json.Unmarshal(body, &record) != nil || record.SchemaVersion != "1" ||
					record.ServerPID != strconv.Itoa(os.Getpid()) ||
					!windowsRelayLaunchHex(record.RuntimeInstanceID, 64) {
					os.Exit(9)
				}
				name = []byte(record.PipeName)
				runtimeID = record.RuntimeInstanceID
			}
		} else {
			name, err = os.ReadFile(filepath.Join(root, "pipe"))
		}
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(name) == 0 {
		os.Exit(3)
	}
	var peer windows.Handle
	var err error
	for i := 0; i < 100; i++ {
		peer, err = openRelayFixturePipe(string(name))
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		os.Exit(4)
	}
	body := []byte("probe")
	if runtimeID != "" {
		body = []byte(`{"operation":"bootstrap","runtimeInstanceID":"` + runtimeID + `"}`)
	}
	request := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
	request = append(request, body...)
	var written uint32
	if err := windows.WriteFile(peer, request, &written, nil); err != nil || written != uint32(len(request)) {
		os.Exit(5)
	}
	var reply [1024]byte
	var read uint32
	if err := windows.ReadFile(peer, reply[:], &read, nil); err != nil || read <= 4 ||
		binary.BigEndian.Uint32(reply[:4]) != read-4 {
		os.Exit(6)
	}
	if runtimeID != "" {
		var bootstrap struct {
			RuntimeInstanceID string `json:"runtimeInstanceID"`
			Secret            string `json:"secret"`
		}
		if json.Unmarshal(reply[4:read], &bootstrap) != nil || bootstrap.RuntimeInstanceID != runtimeID ||
			!windowsRelayLaunchHex(bootstrap.Secret, 64) {
			os.Exit(6)
		}
	} else if string(reply[4:read]) != "ack" {
		os.Exit(6)
	}
	windows.CloseHandle(peer)
	if err := os.WriteFile(filepath.Join(root, "reply"), reply[:read], 0600); err != nil {
		os.Exit(7)
	}
	for i := 0; i < 500; i++ {
		if _, err := os.Stat(filepath.Join(root, "stop")); err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	os.Exit(8)
}

func TestWindowsRelayCommunityHostPipeExactGrandchild(t *testing.T) {
	root := t.TempDir()
	discoveryPath := windowsRelayCommunityDiscoveryPath(root)
	if err := os.MkdirAll(filepath.Dir(discoveryPath), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(job)
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, "cmd.exe", "/c", executable(), "-test.run=^TestWindowsRelayCommunityHostPipePeerFixture$")
	command.Env = append(os.Environ(), communityHostPipeFixtureRoot+"="+root,
		communityHostDiscoveryFixturePath+"="+discoveryPath)
	finished := make(chan error, 1)
	go func() { finished <- runWindowsServerJobCommandObserved(ctx, command, job, nil) }()
	for {
		if _, err := os.Stat(filepath.Join(root, "ready")); err == nil {
			break
		}
		select {
		case err := <-finished:
			t.Fatalf("grandchild fixture exited: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	wrapper, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false,
		windows.GetCurrentProcessId())
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(wrapper)
	previous := &windowsRelayObservedPreviousJob{root: root, wrapperPID: windows.GetCurrentProcessId(), wrapper: wrapper, job: job}
	pinned, err := pinWindowsRelayCommunityProcessForImage(previous, executable())
	if err != nil {
		pids, jobErr := windowsRelayCommunityJobPIDs(job)
		t.Logf("pinning fixture job members: pids=%v queryErr=%v wrapperPID=%d", pids, jobErr, previous.wrapperPID)
		if snapshot, snapshotErr := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0); snapshotErr == nil {
			entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
			for scanErr := windows.Process32First(snapshot, &entry); scanErr == nil; scanErr = windows.Process32Next(snapshot, &entry) {
				for _, pid := range pids {
					if entry.ProcessID == pid {
						process, openErr := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
						if openErr == nil {
							t.Logf("pinning fixture member: pid=%d parent=%d alive=%t inJob=%t imageMatches=%t", pid, entry.ParentProcessID,
								windowsRelayProcessAlive(process), windowsRelayProcessInJob(process, job), windowsRelayMatchesImage(process, executable()))
							_ = windows.CloseHandle(process)
						} else {
							t.Logf("pinning fixture member: pid=%d parent=%d openErr=%v", pid, entry.ParentProcessID, openErr)
						}
					}
				}
			}
			_ = windows.CloseHandle(snapshot)
		} else {
			t.Logf("pinning fixture process snapshot failed: %v", snapshotErr)
		}
		t.Fatal(err)
	}
	defer pinned.close()
	image, err := os.Create(filepath.Join(root, "pinned-image-fixture"))
	if err != nil {
		t.Fatal(err)
	}
	defer image.Close()
	pinned.image = &windowsRelayVerifiedImage{File: image}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	// This native fixture substitutes the test user for SYSTEM/service SID. The
	// production constructor still requires both identities before binding.
	descriptor, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	transport, err := bindWindowsRelayHostPipe(pinned.server, descriptor)
	if err != nil {
		t.Fatal(err)
	}
	host := &windowsRelayCommunityHostPipe{transport: transport, process: pinned}
	defer host.close()
	reader, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatal(err)
	}
	if !pinned.live() || transport.pid != pinned.serverPID || !transport.matchesPinnedProcess() ||
		!windowsRelayLaunchHex(strings.TrimPrefix(transport.name, windowsRelayPipePrefix), 32) {
		t.Fatal("discovery preconditions were not met by the exact process fixture")
	}
	published, err := publishWindowsRelayCommunityDiscoveryForIdentity(discoveryPath, host, user.User.Sid, reader)
	if err != nil {
		t.Fatal(err)
	}
	defer published.close()
	if published.runtimeID == "" {
		t.Fatal("discovery omitted its runtime instance nonce")
	}
	if body, err := os.ReadFile(discoveryPath); err != nil {
		t.Fatalf("fixture could not read published discovery: %v", err)
	} else if !strings.Contains(string(body), published.runtimeID) {
		t.Fatal("published discovery lost its runtime nonce")
	}
	if duplicate, err := publishWindowsRelayCommunityDiscoveryForIdentity(discoveryPath, host, user.User.Sid, reader); err == nil {
		_ = duplicate.close()
		t.Fatal("a second runtime replaced the fixed discovery path")
	}
	done := make(chan error, 1)
	called := make(chan string, 1)
	binding := windowsRelayWorkerBinding{Project: "pawtalk-123456789abc", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	session, err := newWindowsRelayCommunityAuthoritySession(published.runtimeID, binding, "",
		func(context.Context, []byte, func() bool) ([]byte, error) { return []byte("ack"), nil })
	if err != nil {
		t.Fatal(err)
	}
	defer session.clear()
	go func() {
		done <- published.serve(ctx, func(_ context.Context, request []byte, live func() bool) ([]byte, error) {
			if !live() {
				return nil, errWindowsRelayCommunityHostPipe
			}
			called <- string(request)
			return session.handle(ctx, request, live)
		})
	}()
	// The test process shares the pipe ACL, but its PID cannot invoke the handler.
	var wrong windows.Handle
	for deadline := time.Now().Add(time.Second); ; time.Sleep(10 * time.Millisecond) {
		wrong, err = openRelayFixturePipe(transport.name)
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) || time.Now().After(deadline) {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	var discarded [1]byte
	var read uint32
	wrongRead := windows.ReadFile(wrong, discarded[:], &read, nil)
	windows.CloseHandle(wrong)
	if !errors.Is(wrongRead, windows.ERROR_BROKEN_PIPE) && !errors.Is(wrongRead, windows.ERROR_PIPE_NOT_CONNECTED) {
		t.Fatalf("foreign same-account peer was not disconnected: %v", wrongRead)
	}
	if err := os.WriteFile(filepath.Join(root, "allow-discovery"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(root, "reply")); err == nil {
			break
		}
		select {
		case err := <-finished:
			t.Fatalf("fixture exited before reply: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	select {
	case request := <-called:
		if request != `{"operation":"bootstrap","runtimeInstanceID":"`+published.runtimeID+`"}` {
			t.Fatalf("unexpected request: %q", request)
		}
	default:
		t.Fatal("exact grandchild did not invoke Host callback")
	}
	// Releasing the verified image invalidates the process proof while the
	// grandchild is still alive; the listener must withdraw without waiting for
	// the process to exit.
	if err := image.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("Host endpoint remained active after verified image was released")
	}
	if !windowsRelayProcessAlive(pinned.server) {
		t.Fatal("grandchild exited before process-proof invalidation was tested")
	}
	if reopened, err := openRelayFixturePipe(transport.name); !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		if err == nil {
			windows.CloseHandle(reopened)
		}
		t.Fatalf("invalidated process proof left an accessible endpoint: %v", err)
	}
	if _, err := os.Stat(discoveryPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalidated process proof left fixed discovery: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "stop"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
}
