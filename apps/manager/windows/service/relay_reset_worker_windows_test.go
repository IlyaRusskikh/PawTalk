package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

type windowsResetFixtureHead struct {
	Revision  int64  `json:"revision"`
	Operation string `json:"operation"`
	Digest    string `json:"digest"`
}

type windowsResetFixtureBootstrap struct {
	Binding            windowsRelayWorkerBinding `json:"binding"`
	PreviousRelayID    string                    `json:"previousRelayId"`
	PreviousGeneration string                    `json:"previousGeneration"`
	Head               windowsResetFixtureHead   `json:"head"`
	Nonce              string                    `json:"nonce"`
	Key                string                    `json:"key"`
	RestoreOperation   string                    `json:"restoreOperation,omitempty"`
	RetirementDigest   string                    `json:"retirementDigest"`
}

func TestWindowsRelayResetWorkerRunsStoppedTransactionAndExactRetry(t *testing.T) {
	python, manager := os.Getenv("PAWTALK_TEST_RELAY_AUTHORITY_PYTHON"), os.Getenv("PAWTALK_TEST_RELAY_PLAN_MANAGER_EXE")
	server := os.Getenv("PAWTALK_TEST_RELAY_RESET_SERVER_EXE")
	if !filepath.IsAbs(python) || !filepath.IsAbs(manager) || !filepath.IsAbs(server) {
		t.Skip("requires native Python, Manager CLI and Server fixture builds")
	}
	script, err := filepath.Abs("../../tests/manager_relay_worker_windows_fixture.py")
	if err != nil {
		t.Fatal(err)
	}
	for _, detached := range []bool{false, true} {
		t.Run(fmt.Sprintf("detached=%t", detached), func(t *testing.T) {
			checkWindowsRelayResetWorkerFixture(t, python, manager, server, script, detached)
		})
	}
}

func checkWindowsRelayResetWorkerFixture(t *testing.T, python, manager, server, script string, detached bool) {
	t.Helper()
	root := windowsRelayQualifiedTestDirectory(t)
	control, room, installed, floor := fixtureWindowsRelayResetPlan(t, root, detached)
	fixtureWindowsRelayPlanWrite(t, filepath.Join(root, "windows-reset-worker-fixture-only"), []byte("disposable"))
	project := floor["project"].(string)
	work := filepath.Join(root, "opt", "pawtalk-server", "1.2.3")
	binary, err := os.ReadFile(server)
	if err != nil {
		t.Fatal(err)
	}
	server = filepath.Join(work, "pawtalk-server.exe")
	fixtureWindowsRelayPlanWrite(t, server, binary)
	verifiedPath := filepath.Join(work, "verified.json")
	rawVerified, err := os.ReadFile(verifiedPath)
	if err != nil {
		t.Fatal(err)
	}
	var verified struct {
		SHA256 string            `json:"sha256"`
		Files  map[string]string `json:"files"`
	}
	if err := json.Unmarshal(rawVerified, &verified); err != nil {
		t.Fatal(err)
	}
	verified.Files["pawtalk-server.exe"] = fixtureWindowsRelayPlanDigest(binary)
	fixtureWindowsRelayPlanWrite(t, verifiedPath, fixtureWindowsRelayPlanJSON(t, verified))
	seed, err := exec.CommandContext(t.Context(), server, "-test.run=^TestWindowsRelayResetWorkerFixture$", "--", "seed", root, room).CombinedOutput()
	if err != nil {
		t.Fatalf("seed exact Windows database: %v\n%s", err, seed)
	}
	var heads [2]windowsResetFixtureHead
	if err := json.Unmarshal(bytes.SplitN(seed, []byte("\n"), 2)[0], &heads); err != nil {
		t.Fatalf("seed heads: %v\n%s", err, seed)
	}
	floor["authority"].(map[string]any)["committed"] = heads[0]
	floorPath := filepath.Join(control, "relay-recovery-floor.json")
	fixtureWindowsRelayPlanWrite(t, floorPath, fixtureWindowsRelayPlanJSON(t, floor))

	fencePath := windowsRelayParkFencePath(root)
	acquire := func() windows.Handle {
		fence, err := windows.CreateFile(wide(fencePath), windows.GENERIC_READ|windows.GENERIC_WRITE, 0,
			nil, windows.OPEN_ALWAYS, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			t.Fatal(err)
		}
		return fence
	}
	acl := func(windows.Handle) bool { return true }
	hostCommand := func(ctx context.Context, mode string, fence windows.Handle) *exec.Cmd {
		command := exec.CommandContext(ctx, python, "-B", "-I", script, mode, root, strconv.FormatUint(uint64(fence), 10))
		command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(fence)}}
		command.Env = append(os.Environ(), "PAWTALK_MANAGER_HOST="+manager, "PYTHONUTF8=1")
		command.Stderr = os.Stderr
		return command
	}
	inspect := func() windowsRelayResetProposal {
		fence := acquire()
		defer windows.CloseHandle(fence)
		inherited, err := duplicateWindowsRelayRecoveryFence(fence)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(inherited)
		request, err := newWindowsRelayInstalledPlanRequest(root)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		proposal, err := exchangeWindowsRelayResetProposal(hostCommand(ctx, "reset-proposal-fixture", inherited), request, func(offer windowsRelayResetOffer) error {
			return qualifyWindowsRelayResetOffer(request, offer, acl, acl)
		})
		if err != nil {
			t.Fatal(err)
		}
		return proposal
	}

	approved := inspect()
	if approved.Mode != "new" {
		t.Fatal("expected a fresh approved reset")
	}
	directories, err := pinWindowsRelayLaunchDirectories(room)
	if err != nil {
		t.Fatal(err)
	}
	pin := directories[len(directories)-1]
	identity, err := windowsRelayRetirementObject(pin, true)
	directories.close()
	if err != nil {
		t.Fatal(err)
	}
	scope := windowsRelayRetirementScope{Project: project, Volume: filepath.Base(room), Room: identity, Proposal: approved.Proposal,
		Operation: heads[1].Operation, PreviousRelayID: strings.Repeat("a", 64), PreviousGeneration: approved.PreviousGeneration,
		RelayID: strings.Repeat("a", 64), Generation: strings.Repeat("8", 64)}
	if detached {
		scope.RestoreOperation = strings.Repeat("1", 64)
	}
	access := windowsRelayRetirementFixtureAccess(t)
	var retirement string
	run := func(proposal windowsRelayResetProposal, loseFinalize bool) ([]string, error) {
		fence := acquire()
		defer windows.CloseHandle(fence)
		inherited, err := duplicateWindowsRelayRecoveryFence(fence)
		if err != nil {
			return nil, err
		}
		defer windows.CloseHandle(inherited)
		request, err := newWindowsRelayInstalledPlanRequest(root)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		defer cancel()
		host := hostCommand(ctx, "reset-generation-fixture", inherited)
		hostIn, hostOut, err := startWindowsResetFixtureChild(host)
		if err != nil {
			return nil, err
		}
		defer stopWindowsResetFixtureChild(host, hostIn)
		if err := writeWindowsResetFixtureFrame(hostIn, request); err != nil {
			return nil, err
		}
		offerBody, err := readWindowsRelayWorkerFrame(hostOut)
		if err != nil {
			return nil, err
		}
		var offer windowsRelayResetOffer
		if err := json.Unmarshal(offerBody, &offer); err != nil || offer.windowsRelayResetProposal != proposal ||
			offer.RestoreOperation != scope.RestoreOperation {
			return nil, errWindowsRelayResetPlan
		}
		if err := qualifyWindowsRelayResetOffer(request, offer, acl, acl); err != nil {
			return nil, err
		}
		lease, err := openWindowsRelayPayloadRetirement(root, fence, scope, func() error {
			body, err := os.ReadFile(filepath.Join(control, "installed.json"))
			if err != nil || !bytes.Equal(body, installed) {
				return errWindowsRelayRetirement
			}
			return nil
		}, access)
		if err != nil {
			return nil, fmt.Errorf("pin exact retirement scope: %w", err)
		}
		defer lease.close()
		volume, err := duplicateWindowsRelayRecoveryFence(lease.room)
		if err != nil {
			return nil, err
		}
		defer windows.CloseHandle(volume)
		if proposal.Mode == "new" {
			fixtureWindowsRelayPlanWrite(t, filepath.Join(room, lease.slots[0].old, "ciphertext"), []byte("old attachment"))
			fixtureWindowsRelayPlanWrite(t, filepath.Join(control, lease.slots[1].old, "messages"), []byte("old broker payload"))
			retirement, err = lease.retire(ctx)
		} else {
			var reopened string
			reopened, err = lease.verify(ctx)
			if reopened != retirement {
				return nil, fmt.Errorf("reopened retirement differs: %w", err)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("retire native payload namespaces: %w", err)
		}
		randomProof := func() string {
			var value [32]byte
			rand.Read(value[:])
			return hex.EncodeToString(value[:])
		}
		bootstrap := windowsResetFixtureBootstrap{
			Binding:         windowsRelayWorkerBinding{Project: project, RelayID: scope.RelayID, Generation: scope.Generation, RuntimeID: request.RuntimeID},
			PreviousRelayID: scope.PreviousRelayID, PreviousGeneration: scope.PreviousGeneration, Head: heads[1],
			Nonce: randomProof(), Key: randomProof(), RetirementDigest: retirement, RestoreOperation: scope.RestoreOperation,
		}
		if err := writeWindowsResetFixtureFrame(hostIn, map[string]any{"bootstrap": bootstrap, "proposal": proposal.Proposal}); err != nil {
			return nil, err
		}
		verify := func() (string, error) { return lease.verify(ctx) }
		if raw, err := readWindowsResetFixtureVerifiedHost(hostIn, hostOut, verify); err != nil || !bytes.Equal(raw, []byte(`{"operation":"prepared"}`)) {
			return nil, fmt.Errorf("prepare stopped exact worker: %s: %w", raw, err)
		}
		image, err := openWindowsRelayVerifiedImage(server, sha256.Sum256(binary))
		if err != nil {
			return nil, fmt.Errorf("pin exact fixture Server executable: %w", err)
		}
		defer image.Close()
		serverCommand := exec.CommandContext(ctx, server, "-test.run=^TestWindowsRelayResetWorkerFixture$", "--", "run", root, room,
			strconv.FormatUint(uint64(volume), 10), fixtureWindowsRelayPlanDigest(installed))
		serverCommand.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(volume)}}
		serverCommand.Stderr = os.Stderr
		serverIn, serverOut, err := startWindowsResetFixtureChild(serverCommand)
		if err != nil {
			return nil, err
		}
		defer stopWindowsResetFixtureChild(serverCommand, serverIn)
		wire, err := json.Marshal(bootstrap)
		if err != nil {
			return nil, err
		}
		if _, err := serverIn.Write(append(wire, '\n')); err != nil {
			return nil, err
		}
		operations, err := bridgeWindowsResetFixture(hostIn, hostOut, serverIn, serverOut, verify, loseFinalize)
		if err != nil {
			return operations, err
		}
		return operations, errors.Join(serverCommand.Wait(), host.Wait())
	}

	if operations, err := run(approved, true); !errors.Is(err, errWindowsFixtureLostResetFinalization) ||
		strings.Join(operations, ",") != "isolated,reset,reset" {
		t.Fatalf("expected the first run to lose its committed response: %v, %v", operations, err)
	}
	retry := inspect()
	if retry.Mode != "resume" || retry.Proposal == approved.Proposal {
		t.Fatalf("expected independent exact retry proposal: %+v", retry)
	}
	if operations, err := run(approved, false); !errors.Is(err, errWindowsRelayResetPlan) || len(operations) != 0 {
		t.Fatalf("previous approval accepted under changed Host state: %v, %v", operations, err)
	}
	if operations, err := run(retry, false); err != nil || strings.Join(operations, ",") != "isolated,observe,complete" {
		t.Fatalf("exact late retry attempted to reset again: %v, %v", operations, err)
	}
	if output, err := exec.CommandContext(t.Context(), server, "-test.run=^TestWindowsRelayResetWorkerFixture$", "--", "verify", root, room).CombinedOutput(); err != nil {
		t.Fatalf("prior authority denial: %v\n%s", err, output)
	}
	if _, err := os.Stat(filepath.Join(control, "relay-reset-operation.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("confirmed transaction retained a pending reset operation")
	}
	if detached {
		receipt, err := os.ReadFile(filepath.Join(control, "relay-restore-receipt.json"))
		if err != nil || !bytes.Contains(receipt, []byte(`"consumed"`)) {
			t.Fatal("confirmed detached reset did not consume its exact restore receipt")
		}
	}
}

var errWindowsFixtureLostResetFinalization = errors.New("fixture intentionally lost the final reset acknowledgment")

func startWindowsResetFixtureChild(command *exec.Cmd) (io.WriteCloser, io.ReadCloser, error) {
	in, err := command.StdinPipe()
	if err != nil {
		return nil, nil, err
	}
	out, err := command.StdoutPipe()
	if err == nil {
		err = command.Start()
	}
	if err != nil {
		_ = in.Close()
		if out != nil {
			_ = out.Close()
		}
	}
	return in, out, err
}

func stopWindowsResetFixtureChild(command *exec.Cmd, input io.Closer) {
	_ = input.Close()
	if command.ProcessState == nil {
		_ = command.Process.Kill()
		_ = command.Wait()
	}
}

func writeWindowsResetFixtureFrame(output io.Writer, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return writeWindowsRelayWorkerFrame(output, raw)
}

func readWindowsResetFixtureVerifiedHost(hostIn io.Writer, hostOut io.Reader, verify func() (string, error)) ([]byte, error) {
	for range 12 {
		raw, err := readWindowsRelayWorkerFrame(hostOut)
		if err != nil || !bytes.Equal(raw, []byte(`{"operation":"verify-retirement"}`)) {
			return raw, err
		}
		digest, err := verify()
		if err != nil {
			return nil, err
		}
		if err := writeWindowsResetFixtureFrame(hostIn, map[string]string{"retirementDigest": digest}); err != nil {
			return nil, err
		}
	}
	return nil, errors.New("too many retirement checks in a single reset exchange")
}

func bridgeWindowsResetFixture(hostIn io.Writer, hostOut io.Reader, serverIn io.Writer, serverOut io.Reader,
	verify func() (string, error), loseFinalize bool) ([]string, error) {
	input := bufio.NewReaderSize(serverOut, 4097)
	var operations []string
	verified := 0
	observeVerification := func() (string, error) {
		digest, err := verify()
		if err == nil {
			verified++
		}
		return digest, err
	}
	for range 6 {
		line, err := input.ReadSlice('\n')
		if err != nil || len(line) > 4096 {
			return operations, fmt.Errorf("read Server reset frame: %w", err)
		}
		var frame struct {
			Operation string `json:"operation"`
		}
		if err := json.Unmarshal(line, &frame); err != nil {
			return operations, err
		}
		operations = append(operations, frame.Operation)
		if err := writeWindowsRelayWorkerFrame(hostIn, line[:len(line)-1]); err != nil {
			return operations, err
		}
		if frame.Operation == "complete" {
			if extra, err := input.ReadSlice('\n'); len(extra) != 0 || !errors.Is(err, io.EOF) {
				return operations, fmt.Errorf("Server reset completion had trailing output: %w", err)
			}
			if err := writeWindowsResetFixtureFrame(hostIn, map[string]string{"operation": "server-eof"}); err != nil {
				return operations, err
			}
			verified = 0
			raw, err := readWindowsResetFixtureVerifiedHost(hostIn, hostOut, observeVerification)
			if err != nil || verified == 0 || !bytes.Equal(raw, []byte(`{"operation":"completed"}`)) {
				return operations, fmt.Errorf("confirm complete Host reset: %s: %w", raw, err)
			}
			return operations, nil
		}
		verified = 0
		raw, err := readWindowsResetFixtureVerifiedHost(hostIn, hostOut, observeVerification)
		if err != nil {
			return operations, err
		}
		if bytes.HasPrefix(raw, []byte(`{"mac":`)) && verified < 2 {
			return operations, fmt.Errorf("Host %s omitted its before-and-after native verification", frame.Operation)
		}
		if loseFinalize && len(operations) == 3 && frame.Operation == "reset" && bytes.HasPrefix(raw, []byte(`{"mac":`)) {
			return operations, errWindowsFixtureLostResetFinalization
		}
		if _, err := serverIn.Write(append(raw, '\n')); err != nil {
			return operations, err
		}
	}
	return operations, errors.New("too many Server reset exchanges")
}
