package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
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
	"unsafe"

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

type windowsResetFixtureConsent struct {
	Project            string                  `json:"project"`
	Volume             string                  `json:"volume"`
	PreviousRelayID    string                  `json:"previousRelayId"`
	PreviousGeneration string                  `json:"previousGeneration"`
	RelayID            string                  `json:"relayId"`
	Generation         string                  `json:"generation"`
	RestoreOperation   string                  `json:"restoreOperation"`
	Head               windowsResetFixtureHead `json:"head"`
	WindowsConsent     struct {
		Proposal string `json:"proposal"`
		Witness  struct {
			Installed string `json:"installed"`
			Server    string `json:"server"`
			Room      struct {
				VolumeSerial string `json:"volumeSerial"`
				FileIndex    string `json:"fileIndex"`
			} `json:"room"`
		} `json:"witness"`
	} `json:"windowsConsent"`
}

func TestWindowsRelayResetWorkerInstalledEntryRejectsInteractiveCaller(t *testing.T) {
	python := os.Getenv("PAWTALK_TEST_RELAY_AUTHORITY_PYTHON")
	if !filepath.IsAbs(python) {
		t.Skip("requires native Windows Python")
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		t.Skip("requires an interactive non-System token for the negative entry check")
	}
	root := windowsRelayQualifiedTestDirectory(t)
	control, _, _, _ := fixtureWindowsRelayResetPlan(t, root, false)
	fence, err := windows.CreateFile(wide(windowsRelayParkFencePath(root)), windows.GENERIC_READ|windows.GENERIC_WRITE, 0,
		nil, windows.CREATE_NEW, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(fence)
	fixtureWindowsRelayPlanWrite(t, filepath.Join(root, "windows-reset-worker-fixture-only"), []byte("disposable"))
	installed, err := filepath.Abs("../../linux/pawtalk_manager/relay_host_worker.py")
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := filepath.Abs("../../tests/manager_relay_worker_windows_fixture.py")
	if err != nil {
		t.Fatal(err)
	}
	image, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, peer := range []struct {
		name        string
		script      string
		mode        string
		image       string
		fixtureMode bool
	}{
		{"shipped entry", installed, "--drive-reset", image, false},
		{"wrong supervisor image", fixture, "reset-generation-fixture", filepath.Join(root, "other.exe"), true},
	} {
		t.Run(peer.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			err := withWindowsRelayResetChildHandles(fence, true, func(inherited, supervisor windows.Handle) error {
				args := []string{"-B", "-I", peer.script, peer.mode, root,
					strconv.FormatUint(uint64(inherited), 10), strconv.FormatUint(uint64(supervisor), 10)}
				if peer.fixtureMode {
					args = append(args, peer.image)
				}
				command := exec.CommandContext(ctx, python, args...)
				command.Env = append(os.Environ(), "PAWTALK_MANAGER_HOST="+peer.image, "PYTHONUTF8=1")
				command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true,
					AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(inherited), syscall.Handle(supervisor)}}
				// Leave input open and empty. A peer that reached the first
				// request would block, so an immediate refusal is observable.
				input, err := command.StdinPipe()
				if err != nil {
					return err
				}
				defer input.Close()
				out, err := command.Output()
				var exit *exec.ExitError
				if ctx.Err() != nil || len(out) != 0 || !errors.As(err, &exit) || exit.ExitCode() != 1 {
					return fmt.Errorf("private worker did not refuse before reading: %q, %v", out, err)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			assertWindowsRelayRetirementPath(t, filepath.Join(control, "relay-reset-operation.json"), false)
		})
	}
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
	control, room, _, floor := fixtureWindowsRelayResetPlan(t, root, detached)
	fixtureWindowsRelayPlanWrite(t, filepath.Join(root, "windows-reset-worker-fixture-only"), []byte("disposable"))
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
		deadline := time.Now().Add(4 * time.Second)
		for {
			fence, err := windows.CreateFile(wide(fencePath), windows.GENERIC_READ|windows.GENERIC_WRITE, 0,
				nil, windows.OPEN_ALWAYS, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
			if err == nil {
				return fence
			}
			if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) || time.Now().After(deadline) {
				t.Fatal(err)
			}
			time.Sleep(25 * time.Millisecond)
		}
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
	previousGeneration := strings.Repeat("b", 64)
	relayID := strings.Repeat("a", 64)
	oldAttachment := filepath.Join(room, "relay-payload-"+relayID+"-"+previousGeneration, "ciphertext")
	oldBroker := filepath.Join(control, windowsRelayBrokerLeaf(relayID, previousGeneration, filepath.Base(room)), "messages")
	fixtureWindowsRelayPlanWrite(t, oldAttachment, []byte("old attachment"))
	fixtureWindowsRelayPlanWrite(t, oldBroker, []byte("old broker payload"))
	journalPath := filepath.Join(control, "relay-reset-operation.json")
	run := func(proposal, cut string, decision map[string]any) string {
		t.Helper()
		return runWindowsResetFixtureManagerProcess(t, root, room, python, manager, server, script, proposal, cut, decision)
	}
	if marker := run(approved.Proposal, "consent", map[string]any{"generation": strings.Repeat("8", 64), "head": heads[1]}); marker != "cut:consent" {
		t.Fatalf("after consent: %s", marker)
	}
	original, err := os.ReadFile(journalPath)
	if err != nil || !bytes.Contains(original, []byte(approved.Proposal)) {
		t.Fatal("original stopped confirmation was not durable")
	}
	assertWindowsRelayRetirementPath(t, oldAttachment, true)
	assertWindowsRelayRetirementPath(t, oldBroker, true)
	firstResume := inspect()
	if firstResume.Mode != "resume" || firstResume.Proposal == approved.Proposal {
		t.Fatalf("unexpected resume proposal after the first Manager death: %+v", firstResume)
	}
	if marker := run(approved.Proposal, "", nil); marker != "denied" {
		t.Fatalf("replayed fresh approval: %s", marker)
	}
	if marker := run(firstResume.Proposal, "", map[string]any{"generation": strings.Repeat("7", 64), "head": heads[1]}); marker != "denied" {
		t.Fatalf("resume accepted replacement scope: %s", marker)
	}
	if marker := run(firstResume.Proposal, "", map[string]any{"head": windowsResetFixtureHead{Revision: 1, Operation: strings.Repeat("7", 64), Digest: heads[1].Digest}}); marker != "denied" {
		t.Fatalf("resume accepted replacement operation: %s", marker)
	}
	if marker := run(firstResume.Proposal, "retired", nil); marker != "cut:retired" {
		t.Fatalf("after retirement: %s", marker)
	}
	assertWindowsRelayRetirementPath(t, oldAttachment, false)
	assertWindowsRelayRetirementPath(t, oldBroker, false)
	if saved, err := os.ReadFile(journalPath); err != nil || !bytes.Equal(saved, original) {
		t.Fatal("recovering after consent rewrote its original scope")
	}
	if marker := run(inspect().Proposal, "finalize", nil); marker != "cut:finalize" {
		t.Fatalf("after Host finalization: %s", marker)
	}
	if saved, err := os.ReadFile(journalPath); err != nil || !bytes.Equal(saved, original) {
		t.Fatal("recovering after retirement rewrote its original scope")
	}
	retry := inspect()
	if retry.Mode != "resume" || retry.Proposal == firstResume.Proposal {
		t.Fatalf("expected changed Host head in retry proposal: %+v", retry)
	}
	if marker := run(firstResume.Proposal, "", nil); marker != "denied" {
		t.Fatalf("replayed previous resume confirmation: %s", marker)
	}
	if marker := run(retry.Proposal, "", nil); marker != "complete:isolated,observe,complete" {
		t.Fatalf("exact late retry attempted to reset again: %s", marker)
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

func runWindowsResetFixtureManagerProcess(t *testing.T, root, room, python, manager, server, script, proposal, cut string, decision map[string]any) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if decision == nil {
		decision = make(map[string]any, 1)
	}
	decision["proposal"] = proposal
	body, err := json.Marshal(decision)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, self, "-test.run=^TestWindowsResetFixtureManagerChild$", "--",
		root, room, python, manager, server, script, cut)
	command.Stderr = os.Stderr
	command.Stdin = bytes.NewReader(body)
	out, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReaderSize(out, 4096)
	line, err := reader.ReadString('\n')
	if strings.HasPrefix(line, "cut:") {
		if err := command.Process.Kill(); err != nil {
			t.Fatal("interrupt disposable Manager process:", err)
		}
		if err := command.Wait(); err == nil {
			t.Fatal("Manager did not terminate abruptly")
		}
		return strings.TrimSpace(line)
	}
	residue, readErr := io.ReadAll(reader)
	waitErr := command.Wait()
	if err != nil || readErr != nil || waitErr != nil {
		t.Fatalf("disposable Manager run: %q, %q, %v", line, residue, errors.Join(err, readErr, waitErr))
	}
	return strings.TrimSpace(line)
}

func TestWindowsResetFixtureManagerChild(t *testing.T) {
	args := os.Args
	if len(args) != 10 || args[2] != "--" {
		t.Skip("private Windows Manager reset process")
	}
	root, room, python, manager, server, script, cut := args[3], args[4], args[5], args[6], args[7], args[8], args[9]
	if _, err := os.Stat(filepath.Join(root, "windows-reset-worker-fixture-only")); err != nil {
		t.Fatal("disposable reset fixture marker required")
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4097))
	if err != nil || len(raw) > 4096 {
		t.Fatal("invalid fixture confirmation")
	}
	operations, err := runWindowsResetFixtureManager(t, root, room, python, manager, server, script, cut, raw)
	if errors.Is(err, errWindowsRelayResetPlan) {
		fmt.Println("denied")
		os.Exit(0)
	}
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("complete:" + strings.Join(operations, ","))
	os.Exit(0)
}

func runWindowsResetFixtureManager(t *testing.T, root, room, python, manager, server, script, cut string, decision []byte) ([]string, error) {
	t.Helper()
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	fence, err := windows.CreateFile(wide(windowsRelayParkFencePath(root)), windows.GENERIC_READ|windows.GENERIC_WRITE, 0,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(fence)
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(job)
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		return nil, err
	}
	request, err := newWindowsRelayInstalledPlanRequest(root)
	if err != nil {
		return nil, err
	}
	supervisorImage, err := os.Executable()
	if err != nil {
		return nil, err
	}
	var host *exec.Cmd
	var hostIn io.WriteCloser
	var hostOut io.ReadCloser
	err = withWindowsRelayResetChildHandles(fence, true, func(inherited, supervisor windows.Handle) error {
		host = exec.CommandContext(ctx, python, "-B", "-I", script, "reset-generation-fixture", root,
			strconv.FormatUint(uint64(inherited), 10), strconv.FormatUint(uint64(supervisor), 10), supervisorImage)
		host.SysProcAttr = &syscall.SysProcAttr{HideWindow: true,
			AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(inherited), syscall.Handle(supervisor)}}
		host.Env = append(os.Environ(), "PAWTALK_MANAGER_HOST="+manager, "PYTHONUTF8=1")
		host.Stderr = os.Stderr
		var startErr error
		hostIn, hostOut, startErr = startWindowsResetFixtureChild(host, job)
		return startErr
	})
	if err != nil {
		return nil, err
	}
	defer stopWindowsResetFixtureChild(host, hostIn)
	acl := func(windows.Handle) bool { return true }
	offer, err := readWindowsRelayResetOffer(hostIn, hostOut, request, func(offer windowsRelayResetOffer) error {
		return qualifyWindowsRelayResetOffer(request, offer, acl, acl)
	})
	if err != nil {
		return nil, err
	}
	if err := writeWindowsRelayWorkerFrame(hostIn, decision); err != nil {
		return nil, err
	}
	proof, err := readWindowsRelayWorkerFrame(hostOut)
	if err == nil && bytes.Equal(proof, []byte(`{"operation":"denied"}`)) {
		if err := host.Wait(); err != nil {
			return nil, err
		}
		return nil, errWindowsRelayResetPlan
	}
	var consent windowsResetFixtureConsent
	if err != nil || json.Unmarshal(proof, &consent) != nil {
		return nil, fmt.Errorf("read durable reset consent: %w", err)
	}
	scope, serverDigest, err := qualifyWindowsRelayResetConsent(request, offer, fence, proof)
	if err != nil {
		return nil, err
	}
	for name, mutate := range map[string]func(map[string]any){
		"foreign generation": func(record map[string]any) { record["generation"] = offer.PreviousGeneration },
		"foreign room": func(record map[string]any) {
			record["windowsConsent"].(map[string]any)["witness"].(map[string]any)["room"].(map[string]any)["fileIndex"] = strings.Repeat("0", 16)
		},
		"foreign fence": func(record map[string]any) {
			record["windowsConsent"].(map[string]any)["witness"].(map[string]any)["fence"].(map[string]any)["fileIndex"] = strings.Repeat("0", 16)
		},
		"foreign image": func(record map[string]any) {
			record["windowsConsent"].(map[string]any)["witness"].(map[string]any)["server"] = strings.Repeat("0", 64)
		},
		"unexpected field": func(record map[string]any) { record["unexpected"] = true },
	} {
		var record map[string]any
		if json.Unmarshal(proof, &record) != nil {
			return nil, errWindowsRelayResetPlan
		}
		mutate(record)
		tampered, err := json.Marshal(record)
		if err != nil {
			return nil, err
		}
		if _, _, err := qualifyWindowsRelayResetConsent(request, offer, fence, tampered); err == nil {
			return nil, fmt.Errorf("reset supervisor accepted %s", name)
		}
	}
	if cut == "consent" {
		waitForFixtureManagerDeath(ctx, cut)
	}
	durable := consent.WindowsConsent
	if consent.Volume != filepath.Base(room) {
		return nil, errWindowsRelayResetPlan
	}
	lease, err := openWindowsRelayPayloadRetirement(root, fence, scope, func() error {
		body, err := os.ReadFile(filepath.Join(control, "installed.json"))
		if err != nil || fixtureWindowsRelayPlanDigest(body) != durable.Witness.Installed {
			return errWindowsRelayRetirement
		}
		return nil
	}, windowsRelayRetirementFixtureAccess(t))
	if err != nil {
		return nil, fmt.Errorf("pin exact retirement scope: %w", err)
	}
	defer lease.close()
	retirement, err := lease.retire(ctx)
	if err != nil {
		return nil, fmt.Errorf("retire native payload namespaces: %w", err)
	}
	if cut == "retired" {
		waitForFixtureManagerDeath(ctx, cut)
	}
	volume, err := duplicateWindowsRelayRecoveryFence(lease.room)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(volume)
	randomProof := func() string {
		var value [32]byte
		rand.Read(value[:])
		return hex.EncodeToString(value[:])
	}
	bootstrap := windowsResetFixtureBootstrap{
		Binding:         windowsRelayWorkerBinding{Project: scope.Project, RelayID: scope.RelayID, Generation: scope.Generation, RuntimeID: request.RuntimeID},
		PreviousRelayID: scope.PreviousRelayID, PreviousGeneration: scope.PreviousGeneration, Head: consent.Head,
		Nonce: randomProof(), Key: randomProof(), RetirementDigest: retirement, RestoreOperation: scope.RestoreOperation,
	}
	if err := writeWindowsResetFixtureFrame(hostIn, bootstrap); err != nil {
		return nil, err
	}
	verify := func() (string, error) { return lease.verify(ctx) }
	if raw, err := readWindowsResetFixtureVerifiedHost(hostIn, hostOut, verify); err != nil || !bytes.Equal(raw, []byte(`{"operation":"prepared"}`)) {
		return nil, fmt.Errorf("prepare stopped exact worker: %s: %w", raw, err)
	}
	image, err := openWindowsRelayVerifiedImage(server, serverDigest)
	if err != nil {
		return nil, fmt.Errorf("pin exact fixture Server executable: %w", err)
	}
	defer image.Close()
	child := exec.CommandContext(ctx, server, "-test.run=^TestWindowsRelayResetWorkerFixture$", "--", "run", root, room,
		strconv.FormatUint(uint64(volume), 10), durable.Witness.Installed)
	child.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(volume)}}
	child.Stderr = os.Stderr
	serverIn, serverOut, err := startWindowsResetFixtureChild(child, job)
	if err != nil {
		return nil, err
	}
	defer stopWindowsResetFixtureChild(child, serverIn)
	wire, err := json.Marshal(bootstrap)
	if err != nil {
		return nil, err
	}
	if _, err := serverIn.Write(append(wire, '\n')); err != nil {
		return nil, err
	}
	operations, err := bridgeWindowsResetFixture(hostIn, hostOut, serverIn, serverOut, verify, cut == "finalize")
	if cut == "finalize" && errors.Is(err, errWindowsFixtureLostResetFinalization) && strings.Join(operations, ",") == "isolated,reset,reset" {
		waitForFixtureManagerDeath(ctx, cut)
	}
	if err != nil {
		return operations, err
	}
	return operations, errors.Join(child.Wait(), host.Wait())
}

func waitForFixtureManagerDeath(ctx context.Context, cut string) {
	fmt.Println("cut:" + cut)
	<-ctx.Done()
}

func startWindowsResetFixtureChild(command *exec.Cmd, job windows.Handle) (io.WriteCloser, io.ReadCloser, error) {
	in, err := command.StdinPipe()
	if err != nil {
		return nil, nil, err
	}
	out, err := command.StdoutPipe()
	if err == nil {
		err = command.Start()
	}
	if err == nil {
		process, openErr := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(command.Process.Pid))
		err = openErr
		if err == nil {
			err = windows.AssignProcessToJobObject(job, process)
			windows.CloseHandle(process)
		}
		if err != nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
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
