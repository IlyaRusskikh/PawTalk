package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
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
	t.Run("legacy", func(t *testing.T) { testWindowsRelayManagedStandalone(t, false, "", false) })
	t.Run("scoped", func(t *testing.T) { testWindowsRelayManagedStandalone(t, true, "", false) })
	t.Run("scoped managed input", func(t *testing.T) { testWindowsRelayManagedStandalone(t, true, "", true) })
	t.Run("scoped terminal checkpoint", func(t *testing.T) { testWindowsRelayManagedStandalone(t, true, "terminal", true) })
	t.Run("scoped embedded checkpoint", func(t *testing.T) { testWindowsRelayManagedStandalone(t, true, "embedded", true) })
	t.Run("changed installed bytes", func(t *testing.T) { testWindowsRelayManagedStandalone(t, true, "installed bytes", false) })
	t.Run("wrong volume owner", func(t *testing.T) { testWindowsRelayManagedStandalone(t, true, "volume owner", false) })
}

func testWindowsRelayManagedStandalone(t *testing.T, scoped bool, changedState string, managedInput bool) {
	t.Helper()
	embedded := changedState == "embedded"
	terminalMode := changedState == "terminal" || embedded
	if terminalMode {
		changedState = ""
	}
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
	root := windowsRelayQualifiedTestDirectory(t)
	planDir := filepath.Join(root, "fixture-server")
	dir := planDir
	if err := os.Mkdir(planDir, 0700); err != nil {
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
	if output, err := exec.CommandContext(ctx, exe, helper, "--", "plan", string(raw), genesis, planDir).CombinedOutput(); err != nil {
		t.Fatalf("fixture genesis planner: %v\n%s", err, output)
	}
	checkpoint, err := os.ReadFile(filepath.Join(planDir, "fixture-genesis-plan.json"))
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
	var scope []byte
	var stateBinding string
	if scoped {
		dir = filepath.Join(root, "var", "lib", "pawtalk-data", binding.Project)
		control := filepath.Join(root, "var", "lib", "pawtalk-manager")
		for _, path := range []string{dir, control} {
			if err := os.MkdirAll(path, 0700); err != nil {
				t.Fatal(err)
			}
		}
		ownerProject := binding.Project
		if changedState == "volume owner" {
			ownerProject = "pawtalk-ffffffffffff"
		}
		if err := os.WriteFile(dir+".owner", []byte(ownerProject), 0600); err != nil {
			t.Fatal(err)
		}
		state := map[string]any{"project": binding.Project, "volume": binding.Project,
			"windows": map[string]string{"sha256": strings.Repeat("c", 64)}}
		if terminalMode {
			state["version"] = "0.1.0"
			state["image"] = "ghcr.io/ilyarusskikh/pawtalk-server@sha256:" + strings.Repeat("1", 64)
			installedExe := filepath.Join(root, "opt", "pawtalk-server", "0.1.0", "pawtalk-server.exe")
			copyWindowsRelayFixtureExecutable(t, exe, installedExe)
			exe = installedExe
		}
		installed, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		stateDigest := sha256.Sum256(installed)
		if changedState == "installed bytes" {
			installed = append(installed, '\n')
		}
		if err := os.WriteFile(filepath.Join(control, "installed.json"), installed, 0600); err != nil {
			t.Fatal(err)
		}
		stateBinding = hex.EncodeToString(stateDigest[:])
		plan := windowsRelayVerifiedLaunchPlan{binding: binding, genesis: genesis, stateBinding: stateBinding}
		scope, err = plan.scopedBootstrap()
		if err != nil {
			t.Fatal(err)
		}
	}
	payloadPath := filepath.Join(dir, "relay-payload-"+binding.RelayID+"-"+binding.Generation)
	payloadSD, err := windows.SecurityDescriptorFromString("O:" + user + "D:P(A;OICI;FA;;;" + user + ")")
	if err != nil {
		t.Fatal(err)
	}
	payloadSecurity := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: payloadSD}
	if err := windows.CreateDirectory(wide(payloadPath), &payloadSecurity); err != nil {
		t.Fatal(err)
	}
	openPayload := func() (windows.Handle, error) {
		// Give the Manager wider owner access; the Server independently
		// rejects a payload handle with this un-narrowed granted mask.
		return windows.CreateFile(wide(payloadPath), windows.GENERIC_READ|windows.GENERIC_WRITE|
			windows.DELETE|windows.WRITE_DAC|windows.WRITE_OWNER|windowsRelayDirectoryDeleteChild, 0, nil,
			windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	}
	payload, err := openPayload()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if payload != 0 {
			windows.CloseHandle(payload)
		}
	}()
	port := reserveWindowsRelayFixturePort(t)
	var environment *uint16
	if managedInput {
		block, err := windowsRelayManagedEnvironment(append(os.Environ(), "pawtalk_managed_stdin=false"))
		if err != nil {
			t.Fatal(err)
		}
		environment = &block[0]
	}

	var capability *windowsRelayCheckpointLaunch
	var terminal *windowsRelayTerminalCapture
	if terminalMode {
		capability, err = openWindowsRelayCheckpointLaunch(root, binding, descriptor, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer capability.close()
		brokerLimit := int64(1024)
		if embedded {
			if err := capability.openBroker(root, dir, binding, descriptor, nil); err != nil {
				t.Fatal(err)
			}
			brokerLimit = 64 << 10
		}
		terminal = &windowsRelayTerminalCapture{launch: capability, stateBinding: stateBinding,
			limits:   windowsRelayCheckpointLimits{AttachmentLimit: 2, TotalLimit: 16 << 20, BrokerLimit: brokerLimit},
			requests: make(chan windowsRelayCheckpointRequest),
			status:   make(chan windowsRelayRuntimeStatusRequest),
			command: func(ctx context.Context, args []string) *exec.Cmd {
				cmd := exec.CommandContext(ctx, python, append([]string{"-B", "-I", fixture}, args...)...)
				cmd.Stderr = os.Stderr
				return cmd
			},
		}
	}
	child, err := createWindowsRelaySuspendedChildWithCheckpoint(exe, func(inherited windows.Handle) []string {
		args := []string{helper, "--", "serve", strconv.FormatUint(uint64(inherited), 10), string(raw),
			genesis, dir, strconv.Itoa(port), livekit}
		if scoped {
			args[2] = "serve-scoped"
			args = append(args, root)
		}
		if managedInput {
			args[2] = "serve-scoped-managed-input"
		}
		if terminalMode {
			args[2] = "serve-scoped-terminal-checkpoint"
		}
		if embedded {
			args[2] = "serve-scoped-embedded-checkpoint"
		}
		return args
	}, dir, environment, 0, descriptor, payload, nil, managedInput, capability)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.CloseHandle(payload); err != nil {
		t.Fatal(err)
	}
	payload = 0
	defer child.close()
	host, err := bindWindowsRelayHostPipe(child.process.Process, descriptor)
	if err != nil {
		t.Fatal(err)
	}
	command := func(lifetime context.Context, handles []string) *exec.Cmd {
		workerMode := "worker"
		if scoped {
			workerMode = "worker-installed"
		}
		if terminalMode {
			workerMode = "worker-installed-terminal"
		}
		args := []string{"-B", "-I", fixture, workerMode, root}
		cmd := exec.CommandContext(lifetime, python, append(append(args, handles...), string(checkpoint))...)
		cmd.Stderr = os.Stderr
		return cmd
	}
	var launch *windowsRelayManagedLaunch
	var worker *windowsRelayAuthorityWorker
	var hostDone chan error
	if managedInput {
		launch = superviseWindowsRelayManagedLaunch(ctx, func(run context.Context) error {
			if terminal != nil {
				result := serveWindowsRelayChildWithTerminal(run, child, binding, scope, func() bool { return true },
					func() (*windowsRelayHostPipe, error) { return host, nil }, command, root, terminal)
				if err := drainWindowsRelayVerifiedChild(child, 9*time.Second); err != nil {
					return errors.Join(result, err)
				}
				return result
			}
			return runWindowsRelayChild(run, child, binding, scope, func() bool { return true },
				func() (*windowsRelayHostPipe, error) { return host, nil }, command)
		})
		if terminal != nil {
			launch.terminal = terminal.requests
			launch.status = terminal.status
		}
		defer func() {
			launch.cancel(errWindowsRelayManagedStopRequested)
			<-launch.done
		}()
	} else {
		secret := [32]byte{44, 31}
		worker, err = startWindowsRelayAuthorityWorker(ctx, host.process, binding, secret, command)
		if err != nil {
			host.close()
			t.Fatal(err)
		}
		defer worker.stop()
		hostDone = make(chan error, 1)
		go func() { hostDone <- host.serve(worker.context, worker.exchange) }()
		if err := child.resumeWithScope(host.name, secret, scope); err != nil {
			t.Fatal(err)
		}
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
	var connection *tls.Conn
	request := func(method, path, body string, expected int, output any) http.Header {
		t.Helper()
		ctx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
			connection, _ = info.Conn.(*tls.Conn)
		}})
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
		if _, err := io.Copy(io.Discard, result.Body); err != nil {
			t.Fatal(err)
		}
		return result.Header
	}
	var community struct {
		Protocol int `json:"apiProtocolVersion"`
	}
	request(http.MethodGet, "/api/v3/session/challenge", "", http.StatusOK, &community)
	if community.Protocol != 3 {
		t.Fatalf("expected standalone Community API 3, got %d", community.Protocol)
	}
	if terminalMode {
		const ready = "fixture-checkpoint-ready"
		for {
			if diagnostic, err := os.ReadFile(filepath.Join(dir, "fixture-checkpoint-start-error")); err == nil {
				t.Fatalf("embedded Relay fixture did not start: %s", diagnostic)
			}
			if _, err := os.Stat(filepath.Join(dir, ready)); err == nil {
				break
			} else if !errors.Is(err, os.ErrNotExist) || ctx.Err() != nil || !windowsRelayProcessAlive(child.process.Process) {
				t.Fatalf("managed Relay did not become ready to checkpoint: %v", err)
			}
			time.Sleep(30 * time.Millisecond)
		}
		client.CloseIdleConnections()
		var runtimeBrokerLimit int64
		if embedded && os.Getenv("PAWTALK_TEST_RELAY_LEGACY_RUNTIME_STATUS") != "1" {
			raw, err := os.ReadFile(filepath.Join(dir, "fixture-runtime-broker-limit"))
			if err != nil {
				t.Fatal(err)
			}
			runtimeBrokerLimit, err = strconv.ParseInt(string(raw), 10, 64)
			if err != nil || runtimeBrokerLimit <= 0 {
				t.Fatal("missing fixture stream limit", err)
			}
		}
		projectObservation := func(action, attestation string) string {
			cmd := exec.CommandContext(ctx, python, "-B", "-I", fixture, action, root)
			cmd.Stdin = strings.NewReader(attestation)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("installed Manager did not project %s: %v\n%s", action, err, output)
			}
			return strings.TrimSpace(string(output))
		}
		persistOperations := func(ctx context.Context, attestation []byte) error {
			return runWindowsRelayOperationsWorker(ctx, attestation, func(parent, input string) *exec.Cmd {
				return exec.CommandContext(ctx, python, "-B", "-I", fixture, "operations-inherited-fixture", root, parent, input, executable())
			})
		}
		checkpointWindowsRelayFixture(t, ctx, root, user, launch, child, runtimeBrokerLimit, projectObservation, persistOperations,
			func(ctx context.Context, operation string) error {
				cmd := exec.CommandContext(ctx, python, "-B", "-I", fixture, "publish-retired-fixture", root, operation)
				if output, err := cmd.CombinedOutput(); err != nil {
					return fmt.Errorf("publish, verify and import captured room pair: %w\n%s", err, output)
				}
				return nil
			})
		return
	}
	const mailbox = "/api/dm/v1/mailbox"
	if changedState != "" {
		request(http.MethodPost, mailbox, `{"op":"begin"}`, http.StatusNotFound, nil)
		reopened, err := openPayload()
		if err != nil {
			t.Fatalf("rejected Relay start retained the payload handle: %v", err)
		}
		windows.CloseHandle(reopened)
		return
	}
	challenge := fmt.Sprintf(`{"op":"begin","profileId":"%s","deviceId":"%s","rosterHead":"%s","scopes":8}`,
		strings.Repeat("4", 64), strings.Repeat("5", 64), strings.Repeat("6", 64))
	var relay struct {
		Challenge struct {
			RuntimeID    string `json:"runtimeId"`
			RelayID      string `json:"relayId"`
			GenerationID string `json:"generationId"`
			Nonce        string `json:"nonce"`
			IssuedMS     int64  `json:"issuedMs"`
			ExpiresMS    int64  `json:"expiresMs"`
		} `json:"challenge"`
	}
	beginHeaders := request(http.MethodPost, mailbox, challenge, http.StatusOK, &relay)
	if beginHeaders.Get("PawTalk-Direct-Consent") != "" || beginHeaders.Get("PawTalk-Direct-Consent-Issue") != "" {
		t.Fatal("mailbox advertised consent before session authentication")
	}
	if relay.Challenge.RuntimeID != binding.RuntimeID || relay.Challenge.RelayID != binding.RelayID ||
		relay.Challenge.GenerationID != binding.Generation {
		t.Fatalf("mailbox challenge did not bind the managed launch: %+v", relay)
	}
	beginConnection := connection
	if beginConnection == nil {
		t.Fatal("challenge did not use the expected pinned TLS connection")
	}
	tlsState := beginConnection.ConnectionState()
	exported, err := tlsState.ExportKeyingMaterial("EXPORTER-PawTalk-Relay-Session-v1", nil, 32)
	if err != nil {
		t.Fatal(err)
	}
	fields := []string{"pawtalk-relay-device-session-prototype-v1", binding.RelayID, binding.Generation, binding.RuntimeID,
		strings.Repeat("4", 64), strings.Repeat("5", 64), strings.Repeat("6", 64),
		"8", relay.Challenge.Nonce, strconv.FormatInt(relay.Challenge.IssuedMS, 10),
		strconv.FormatInt(relay.Challenge.ExpiresMS, 10), hex.EncodeToString(exported)}
	var frame []byte
	for _, field := range fields {
		frame = binary.BigEndian.AppendUint32(frame, uint32(len(field)))
		frame = append(frame, field...)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{101}, ed25519.SeedSize))
	proof := base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, frame))
	finish := fmt.Sprintf(`{"op":"finish","nonce":"%s","signature":"%s"}`, relay.Challenge.Nonce, proof)
	var signedIn struct {
		Credential string `json:"credential"`
	}
	headers := request(http.MethodPost, mailbox, finish, http.StatusOK, &signedIn)
	if beginConnection != connection || signedIn.Credential == "" || headers.Get("PawTalk-Attachments") != "1" {
		t.Fatal("native attachment lease was not composed into the authenticated managed mailbox")
	}
	if headers.Get("PawTalk-Direct-Consent") != "1" || headers.Get("PawTalk-Direct-Consent-Issue") != "1" {
		t.Fatal("authenticated managed mailbox did not advertise its standalone durable issuer")
	}
	if reopened, err := openPayload(); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		if err == nil {
			windows.CloseHandle(reopened)
		}
		t.Fatalf("child did not hold the generation directory exclusively: %v", err)
	}
	request(http.MethodPost, mailbox, strings.Replace(challenge, strings.Repeat("4", 64), strings.Repeat("a", 64), 1),
		http.StatusForbidden, nil)
	if err := os.WriteFile(filepath.Join(dir, "fixture-start-exchange"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	for {
		_, err := os.Stat(filepath.Join(dir, "fixture-exchange-verified"))
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrNotExist) || ctx.Err() != nil || !windowsRelayProcessAlive(child.process.Process) {
			t.Fatalf("managed two-profile exchange did not finish: %v", err)
		}
		time.Sleep(30 * time.Millisecond)
	}
	if managedInput {
		client.CloseIdleConnections()
		grace, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		if state, err := launch.stop(grace); state != windowsRelayManagedStopDrained || err != nil {
			t.Fatalf("qualified launch did not complete a clean Server stop: %s, %v", state, err)
		}
	} else {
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
	}
	if state, err := windows.WaitForSingleObject(child.process.Process, 6000); err != nil || state != windows.WAIT_OBJECT_0 {
		t.Fatalf("standalone Server did not shut down: %d, %v", state, err)
	}
	var exit uint32
	if err := windows.GetExitCodeProcess(child.process.Process, &exit); err != nil || exit != 0 {
		t.Fatalf("standalone Server exit: %d, %v", exit, err)
	}
	reopened, err := openPayload()
	if err != nil {
		t.Fatalf("stopped child did not release the generation directory: %v", err)
	}
	windows.CloseHandle(reopened)
}

func checkpointWindowsRelayFixture(t *testing.T, ctx context.Context, root, user string, launch *windowsRelayManagedLaunch,
	child *windowsRelaySuspendedChild, runtimeBrokerLimit int64, projectObservation func(string, string) string,
	persistOperations func(context.Context, []byte) error,
	publish func(context.Context, string) error) {
	t.Helper()
	sid, err := windows.StringToSid(user)
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := windows.SecurityDescriptorFromString("O:" + user + "D:P(A;;0x00120183;;;" + user + ")")
	if err != nil {
		t.Fatal(err)
	}
	name := windowsRelayRecoveryPipeName(root)
	pipe, err := createWindowsRelayRecoveryPipe(name, descriptor)
	if err != nil {
		t.Fatal(err)
	}
	parent, err := windows.OpenProcess(windows.SYNCHRONIZE, false, windows.GetCurrentProcessId())
	if err != nil {
		windows.CloseHandle(pipe)
		t.Fatal(err)
	}
	defer windows.CloseHandle(parent)
	service, cancel := context.WithCancel(ctx)
	finished := make(chan struct{})
	transport := &windowsRelayHostPipe{pipe: pipe, process: parent}
	callbackErrors := make(chan error, 2)
	owner := windowsRelayResidentOwner{root: root, life: ctx, run: &windowsRelayResidentRun{launch: launch}}
	go func() {
		defer close(finished)
		defer windows.CloseHandle(pipe)
		serveWindowsRelayLocalPipe(service, transport, func() {
			exchangeWindowsRelayRecoveryActions(service, transport, root, func() bool {
				return windowsRelayPipeClientIs(pipe, sid)
			}, func(context.Context, string) error {
				return errors.New("room selection was not requested")
			}, func(ctx context.Context) (string, error) {
				operation, err := launch.captureAndStop(ctx)
				callbackErrors <- err
				if err != nil {
					return "", err
				}
				// Exercise a publication interruption after the writer has retired.
				return operation, errors.New("interrupted before publishing the archive")
			}, func(ctx context.Context, operation string) error {
				err := publish(ctx, operation)
				callbackErrors <- err
				return err
			}, owner.observeRuntime, nil, owner.observeInventory)
		})
	}()
	defer func() { cancel(); <-finished }()
	call := func(action windowsRelayRecoveryAction, operation string) (string, error) {
		return callWindowsRelayRecoveryAction(ctx, name, parent, root, action, operation, func(pipe windows.Handle) bool {
			var pid uint32
			return windows.GetNamedPipeServerProcessId(pipe, &pid) == nil && pid == windows.GetCurrentProcessId()
		})
	}
	sample, err := call(windowsRelayObserveRuntime, "")
	if runtimeBrokerLimit > 0 {
		var result struct {
			Sample struct {
				ObservedAt int64 `json:"observedAtMs"`
				Disk       *struct {
					ObservedAt int64 `json:"observedAtMs"`
					ExpiresAt  int64 `json:"expiresAtMs"`
					Free       int64 `json:"freeBytes"`
					Minimum    int64 `json:"minimum"`
					Recovery   int64 `json:"recovery"`
				} `json:"disk"`
				Sampled map[string]struct {
					Value int64  `json:"value"`
					Limit *int64 `json:"limit"`
				} `json:"metrics"`
			} `json:"sample"`
		}
		legacy := os.Getenv("PAWTALK_TEST_RELAY_V1_RUNTIME_STATUS") == "1"
		names := []string{"profiles", "externalProfiles", "grantRecords", "queueBytes", "attachmentBytes"}
		if !legacy {
			names = append(names, "connections")
		}
		if err != nil || json.Unmarshal([]byte(sample), &result) != nil || result.Sample.ObservedAt <= 0 || len(result.Sample.Sampled) != len(names) {
			t.Fatalf("current installed writer did not authenticate runtime counters: %v, observedAt=%d, metrics=%v, disk=%+v",
				err, result.Sample.ObservedAt, result.Sample.Sampled, result.Sample.Disk)
		}
		for _, measured := range names {
			if _, present := result.Sample.Sampled[measured]; !present {
				t.Fatalf("missing measured %s", measured)
			}
		}
		if usage := result.Sample.Sampled["queueBytes"]; usage.Limit == nil || *usage.Limit != runtimeBrokerLimit || usage.Value <= 0 || usage.Value > runtimeBrokerLimit {
			t.Fatalf("unexpected exact broker result: %+v", usage)
		}
		if result.Sample.Sampled["profiles"].Value != 2 || result.Sample.Sampled["externalProfiles"].Value != 2 ||
			result.Sample.Sampled["grantRecords"].Value != 2 || result.Sample.Sampled["attachmentBytes"].Value != 0 {
			t.Fatal("runtime sample does not describe the exact fixture occupancy")
		}
		if !legacy {
			sessions, disk := result.Sample.Sampled["connections"], result.Sample.Disk
			if sessions.Limit == nil || *sessions.Limit != 6 || sessions.Value < 1 || sessions.Value > *sessions.Limit ||
				disk == nil || disk.Minimum != 64<<20 || disk.Recovery != 128<<20 || disk.Free <= 0 ||
				disk.ObservedAt > result.Sample.ObservedAt || disk.ExpiresAt <= result.Sample.ObservedAt {
				t.Fatalf("missing exact session or disk evidence: %+v %+v", sessions, disk)
			}
			t.Logf("authorized sessions %d / %d; minimum-volume bytes free %d, admission threshold %d, recovery threshold %d",
				sessions.Value, *sessions.Limit, disk.Free, disk.Minimum, disk.Recovery)
		} else if result.Sample.Disk != nil {
			t.Fatal("legacy worker supplied disk evidence")
		}
		projectObservation("runtime-projection-fixture", sample)
		if legacy {
			// This optional run qualifies the older peer's status protocol.
			// The current-peer run below covers terminal archive publication.
			t.Logf("older writer authenticated and projected %d legacy counters", len(names))
		}
	} else if err == nil || sample != "" {
		t.Fatal("an unsupported installed Server supplied a runtime observation")
	}
	operationsQualified := runtimeBrokerLimit > 0 && os.Getenv("PAWTALK_TEST_RELAY_OPERATIONS_STATUS") == "1"
	operationsUnsupported := runtimeBrokerLimit == 0 || os.Getenv("PAWTALK_TEST_RELAY_V1_RUNTIME_STATUS") == "1"
	var retainedOperations string
	if operationsQualified {
		attestation := captureTimedWindowsRelayOperationsFixture(t, ctx, &owner, persistOperations)
		verifyWindowsRelayOperationsFixture(t, attestation, nil, runtimeBrokerLimit)
		retainedOperations = projectObservation("operations-projection-fixture", attestation)
		t.Log("background Manager persisted exact operations counts through its inherited worker; a duplicate observation did not accumulate counts")
	} else if operationsUnsupported {
		if observed, err := call(windowsRelayObserveOperations, ""); observed != "" || err == nil {
			t.Fatal("an unsupported writer supplied an operations observation")
		}
		if got := projectObservation("operations-projection-fixture", "null"); got != "[]" {
			t.Fatalf("unsupported writer changed the local operations export: %s", got)
		}
	}
	inventoryQualified := runtimeBrokerLimit > 0 && os.Getenv("PAWTALK_TEST_RELAY_GRANT_INVENTORY") == "1"
	if inventoryQualified {
		raw, err := call(windowsRelayObserveInventory, "")
		var attestation struct {
			Sample struct {
				Version int `json:"version"`
				Entries []struct {
					ProfileID string `json:"profileId"`
					GrantID   string `json:"grantId"`
					Source    int    `json:"source"`
				} `json:"entries"`
			} `json:"sample"`
		}
		if err != nil || json.Unmarshal([]byte(raw), &attestation) != nil ||
			attestation.Sample.Version != 1 || len(attestation.Sample.Entries) != 2 {
			t.Fatalf("unexpected operator grant inventory: %v", err)
		}
		for _, row := range attestation.Sample.Entries {
			if row.ProfileID == "" || row.GrantID == "" || row.Source != 1 {
				t.Fatal("expected individually approved fixture profiles")
			}
		}
		projectObservation("grant-inventory-fixture", raw)
		if got, err := call(windowsRelayObserveInventory, "unsupported-cursor"); got != "" || err == nil {
			t.Fatal("an invalid continuation supplied a page")
		}
		t.Log("Manager projected the exact active grants through the protected operator pipe")
	}
	operation, err := call(windowsRelayCaptureRoom, "")
	if !errors.Is(err, errWindowsRelayCheckpointPair) || !windowsRelayLaunchHex(operation, 32) {
		select {
		case cause := <-callbackErrors:
			t.Fatalf("capture and retire: %q, %v (worker: %v)", operation, err, cause)
		default:
			t.Fatalf("capture and retire: %q, %v", operation, err)
		}
	}
	<-callbackErrors // The completed capture sent a result before returning its operation.
	if drained, err := observeWindowsRelayChildDrained(child.process.Process, child.job); !drained || err != nil {
		t.Fatalf("retirement completed without a drained Job: %v", err)
	}
	if observed, err := call(windowsRelayObserveRuntime, ""); observed != "" || err == nil {
		t.Fatal("a retired writer supplied a runtime observation")
	}
	if inventoryQualified {
		if observed, err := call(windowsRelayObserveInventory, ""); observed != "" || err == nil {
			t.Fatal("a retired writer supplied a grant inventory")
		}
	}
	if operationsQualified || operationsUnsupported {
		if observed, err := call(windowsRelayObserveOperations, ""); observed != "" || err == nil {
			t.Fatal("a retired writer supplied an operations observation")
		}
		expected := "[]"
		if operationsQualified {
			expected = retainedOperations
		}
		if got := projectObservation("operations-projection-fixture", "null"); got != expected {
			t.Fatalf("retirement changed the local operations export: %s", got)
		}
		t.Log("retired writer supplied no observation and Manager kept only its verified operations history")
	}
	if os.Getenv("PAWTALK_TEST_RELAY_V1_RUNTIME_STATUS") == "1" {
		return
	}
	retry, err := call(windowsRelayPublishRoom, operation)
	if err != nil || retry != operation {
		select {
		case cause := <-callbackErrors:
			t.Fatalf("publish retired checkpoint: %q, %v (worker: %v)", retry, err, cause)
		default:
			t.Fatalf("publish retired checkpoint: %q, %v", retry, err)
		}
	}
}

func captureTimedWindowsRelayOperationsFixture(t *testing.T, ctx context.Context, owner *windowsRelayResidentOwner,
	persist func(context.Context, []byte) error) string {
	t.Helper()
	scope, cancel := context.WithTimeout(ctx, 5*time.Second)
	done := make(chan struct{})
	type collected struct {
		sample string
		err    error
	}
	result := make(chan collected, 1)
	go func() {
		defer close(done)
		owner.collectOperations(scope, 50*time.Millisecond, func(ctx context.Context, sample []byte) error {
			err := persist(ctx, sample)
			result <- collected{string(sample), err}
			return err
		})
	}()
	defer func() { cancel(); <-done }()
	select {
	case got := <-result:
		if got.err != nil {
			t.Fatalf("timed Manager collection could not persist: %v", got.err)
		}
		return got.sample
	case <-scope.Done():
		t.Fatalf("timed Manager collection did not observe the managed Relay: %v", scope.Err())
	}
	return ""
}

func verifyWindowsRelayOperationsFixture(t *testing.T, attestation string, err error, runtimeBrokerLimit int64) {
	t.Helper()
	var result struct {
		Sample struct {
			Version           int
			ObservedAt        int64 `json:"observedAtMs"`
			CoverageStartedAt int64 `json:"coverageStartedAtMs"`
			Windows           []struct {
				Start   int64 `json:"startMs"`
				Partial bool
				Counts  map[string]int64
			}
			Metrics map[string]struct {
				Value int64
				Limit *int64
			}
		}
	}
	if err != nil || json.Unmarshal([]byte(attestation), &result) != nil {
		t.Fatalf("installed worker did not authenticate the optional operations offer: %v", err)
	}
	sample := result.Sample
	windows := sample.Windows
	if sample.Version != 1 || sample.CoverageStartedAt < 1 || sample.ObservedAt < sample.CoverageStartedAt ||
		len(windows) < 1 || len(windows) > 2 || !windows[len(windows)-1].Partial ||
		windows[len(windows)-1].Start != sample.ObservedAt-sample.ObservedAt%60000 {
		t.Fatalf("incorrect measured operations windows: %+v", sample)
	}
	var starts int64
	for _, window := range windows {
		starts += window.Counts["started"]
	}
	queue := sample.Metrics["queueBytes"]
	if starts != 1 || queue.Limit == nil || *queue.Limit != runtimeBrokerLimit || queue.Value <= 0 ||
		sample.Metrics["profiles"].Value != 2 {
		t.Fatalf("operations do not describe the verified fixture run: %+v", sample)
	}
	t.Logf("authenticated operations: %d window(s), %d start, %d admitted profiles", len(windows), starts, sample.Metrics["profiles"].Value)
}

func copyWindowsRelayFixtureExecutable(t *testing.T, source, destination string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
		t.Fatal(err)
	}
	from, err := os.Open(source)
	if err != nil {
		t.Fatal(err)
	}
	defer from.Close()
	to, err := os.Create(destination)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(to, from)
	if err = errors.Join(err, to.Close()); err != nil {
		t.Fatal(err)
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
	var lastError error
	for range 64 {
		// Sample across the test range so Windows does not choose consecutive
		// ephemeral ports from the same unavailable neighborhood.
		port := 20000 + rand.IntN(28000)
		base, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			lastError = err
			continue
		}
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
		lastError = errors.Join(rtcErr, udpErr, mediaErr)
	}
	t.Fatalf("no available loopback fixture port group: %v", lastError)
	return 0
}
