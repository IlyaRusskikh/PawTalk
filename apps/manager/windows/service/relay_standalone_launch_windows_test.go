package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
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

func TestWindowsRelayManagedStandaloneServesCommunityAndProtectsMailbox(t *testing.T) {
	python := os.Getenv("PAWTALK_TEST_RELAY_AUTHORITY_PYTHON")
	exe := os.Getenv("PAWTALK_TEST_RELAY_SERVER_BOOTSTRAP_EXE")
	if python == "" || exe == "" {
		t.Skip("requires native Python and a disposable compiled Server test executable")
	}
	if !filepath.IsAbs(exe) || filepath.Base(exe) != "pawtalk-relay-bootstrap-server.exe" {
		t.Fatal("invalid isolated Server test executable")
	}
	fixture, err := filepath.Abs("../../tests/manager_relay_worker_windows_fixture.py")
	if err != nil {
		t.Fatal(err)
	}
	livekit := os.Getenv("PAWTALK_LIVEKIT_EXECUTABLE")
	if livekit == "" {
		livekit, err = filepath.Abs("../../../../resources/server/livekit-server.exe")
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(livekit); errors.Is(err, os.ErrNotExist) {
		t.Skip("native Windows LiveKit binary unavailable")
	} else if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	dir := filepath.Join(root, "fixture-server")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	binding := windowsRelayWorkerBinding{Project: "pawtalk-012345abcdef", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("5", 32)}
	raw, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	genesis := strings.Repeat("d", 64)
	helper := "-test.run=^TestWindowsRelayManagedStartupFixture$"
	if output, err := exec.CommandContext(ctx, exe, helper, "--", "plan", string(raw), genesis, dir).CombinedOutput(); err != nil {
		t.Fatalf("fixture genesis planner: %v\n%s", err, output)
	}
	checkpoint, err := os.ReadFile(filepath.Join(dir, "fixture-genesis-plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	sid, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	user := sid.User.Sid.String()
	descriptor, err := windows.SecurityDescriptorFromString("O:" + user + "D:P(A;;GA;;;" + user + ")")
	if err != nil {
		t.Fatal(err)
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(job)
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		t.Fatal(err)
	}
	port := reserveWindowsRelayFixturePort(t)
	child, err := createWindowsRelaySuspendedChild(exe, func(inherited windows.Handle) []string {
		return []string{helper, "--", "serve", strconv.FormatUint(uint64(inherited), 10), string(raw),
			genesis, dir, strconv.Itoa(port), livekit}
	}, dir, nil, 0, descriptor)
	if err != nil {
		t.Fatal(err)
	}
	defer child.close()
	if err := windows.AssignProcessToJobObject(job, child.process.Process); err != nil {
		t.Fatal(err)
	}
	host, err := bindWindowsRelayHostPipe(child.process.Process, descriptor)
	if err != nil {
		t.Fatal(err)
	}
	secret := [32]byte{44, 31}
	worker, err := startWindowsRelayAuthorityWorker(ctx, host.process, binding, secret,
		func(lifetime context.Context, handles []string) *exec.Cmd {
			args := []string{"-B", "-I", fixture, "worker", root}
			cmd := exec.CommandContext(lifetime, python, append(append(args, handles...), string(checkpoint))...)
			cmd.Stderr = os.Stderr
			return cmd
		})
	if err != nil {
		host.close()
		t.Fatal(err)
	}
	defer worker.stop()
	hostDone := make(chan error, 1)
	go func() { hostDone <- host.serve(worker.context, worker.exchange) }()
	if err := child.resume(host.name, secret); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if windowsRelayProcessAlive(child.process.Process) {
			_ = os.WriteFile(filepath.Join(dir, "fixture-stop"), nil, 0600)
			_, _ = windows.WaitForSingleObject(child.process.Process, 6000)
		}
	}()
	client := windowsRelayFixtureClient(t, ctx, child.process.Process, dir)
	defer client.CloseIdleConnections()
	base := fmt.Sprintf("https://127.0.0.1:%d", port)
	for {
		result, err := client.Get(base + "/healthz")
		if err == nil {
			result.Body.Close()
			if result.StatusCode == http.StatusOK {
				break
			}
		}
		if ctx.Err() != nil || !windowsRelayProcessAlive(child.process.Process) {
			t.Fatalf("standalone Server did not become healthy: %v", err)
		}
		time.Sleep(30 * time.Millisecond)
	}
	request := func(method, path, body string, expected int, output any) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		result, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer result.Body.Close()
		if result.StatusCode != expected {
			t.Fatalf("%s %s returned %d, want %d", method, path, result.StatusCode, expected)
		}
		if output != nil {
			if err := json.NewDecoder(result.Body).Decode(output); err != nil {
				t.Fatal(err)
			}
		}
	}
	var community struct {
		Protocol int `json:"apiProtocolVersion"`
	}
	request(http.MethodGet, "/api/v3/session/challenge", "", http.StatusOK, &community)
	if community.Protocol != 3 {
		t.Fatalf("expected standalone Community API 3, got %d", community.Protocol)
	}
	const mailbox = "/api/dm/v1/mailbox"
	challenge := fmt.Sprintf(`{"op":"begin","profileId":"%s","deviceId":"%s","rosterHead":"%s","scopes":8}`,
		strings.Repeat("4", 64), strings.Repeat("5", 64), strings.Repeat("6", 64))
	var relay struct {
		Challenge struct {
			RuntimeID    string `json:"runtimeId"`
			RelayID      string `json:"relayId"`
			GenerationID string `json:"generationId"`
		} `json:"challenge"`
	}
	request(http.MethodPost, mailbox, challenge, http.StatusOK, &relay)
	if relay.Challenge.RuntimeID != binding.RuntimeID || relay.Challenge.RelayID != binding.RelayID ||
		relay.Challenge.GenerationID != binding.Generation {
		t.Fatalf("mailbox challenge did not bind the managed launch: %+v", relay)
	}
	request(http.MethodPost, mailbox, strings.Replace(challenge, strings.Repeat("4", 64), strings.Repeat("a", 64), 1),
		http.StatusForbidden, nil)
	worker.stop()
	select {
	case err := <-hostDone:
		if err != nil && !errors.Is(err, errWindowsRelayPeer) && !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("authority pipe outlived worker teardown")
	}
	request(http.MethodPost, mailbox, challenge, http.StatusForbidden, nil)
	request(http.MethodGet, "/healthz", "", http.StatusOK, nil)
	request(http.MethodGet, "/api/v3/session/challenge", "", http.StatusOK, nil)
	if err := os.WriteFile(filepath.Join(dir, "fixture-stop"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if state, err := windows.WaitForSingleObject(child.process.Process, 6000); err != nil || state != windows.WAIT_OBJECT_0 {
		t.Fatalf("standalone Server did not shut down: %d, %v", state, err)
	}
	var exit uint32
	if err := windows.GetExitCodeProcess(child.process.Process, &exit); err != nil || exit != 0 {
		t.Fatalf("standalone Server exit: %d, %v", exit, err)
	}
}

func windowsRelayFixtureClient(t *testing.T, ctx context.Context, process windows.Handle, dir string) *http.Client {
	t.Helper()
	for {
		cert, err := os.ReadFile(filepath.Join(dir, "fixture-tls.pem"))
		if err == nil {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(cert) {
				t.Fatal("invalid standalone fixture certificate")
			}
			return &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}},
			}}
		}
		if !errors.Is(err, os.ErrNotExist) || ctx.Err() != nil || !windowsRelayProcessAlive(process) {
			t.Fatalf("standalone fixture certificate unavailable: %v", err)
		}
		time.Sleep(30 * time.Millisecond)
	}
}

func reserveWindowsRelayFixturePort(t *testing.T) int {
	t.Helper()
	for range 64 {
		base, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := base.Addr().(*net.TCPAddr).Port
		rtc, rtcErr := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port+1))
		udp, udpErr := net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", port+2))
		media, mediaErr := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port+3))
		base.Close()
		if rtcErr == nil {
			rtc.Close()
		}
		if udpErr == nil {
			udp.Close()
		}
		if mediaErr == nil {
			media.Close()
		}
		if rtcErr == nil && udpErr == nil && mediaErr == nil {
			return port
		}
	}
	t.Fatal("no available loopback fixture port group")
	return 0
}
