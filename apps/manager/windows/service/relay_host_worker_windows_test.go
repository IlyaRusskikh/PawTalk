package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsRelayWorkerUsesOnlyShippedBootstrap(t *testing.T) {
	installer := t.TempDir()
	bundle := filepath.Join(installer, "bootstrap", "manager", "pawtalk_manager")
	if err := os.MkdirAll(bundle, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "controller.py"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := shippedWindowsRelayWorker(installer); err == nil {
		t.Fatal("an installer without its Relay worker was accepted")
	}
	script := filepath.Join(bundle, "relay_host_worker.py")
	if err := os.WriteFile(script, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if actual, err := shippedWindowsRelayWorker(installer); err != nil || actual != script {
		t.Fatalf("wrong installed Relay worker: %q, %v", actual, err)
	}
}

func TestWindowsRelayNamedPipeUsesDurableAuthorityWorker(t *testing.T) {
	python := os.Getenv("PAWTALK_TEST_RELAY_AUTHORITY_PYTHON")
	if python == "" {
		t.Skip("set PAWTALK_TEST_RELAY_AUTHORITY_PYTHON to the native Python executable")
	}
	fixture, err := filepath.Abs("../../tests/manager_relay_worker_windows_fixture.py")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 16*time.Second)
	defer cancel()
	server := exec.CommandContext(ctx, python, "-B", "-I", fixture, "server")
	server.Stdout, server.Stderr = os.Stdout, os.Stderr
	input, err := server.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if server.ProcessState == nil {
			cancel()
			_ = server.Wait()
		}
	}()
	process, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(server.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(process)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	host, err := bindWindowsRelayHostPipe(process, descriptor)
	if err != nil {
		t.Fatal(err)
	}
	started := false
	defer func() {
		if !started {
			host.close()
		}
	}()
	binding := windowsRelayWorkerBinding{Project: "pawtalk-012345abcdef", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("1", 32)}
	secret := [32]byte{12, 34}
	workerCommand := func(lifetime context.Context, handles []string) *exec.Cmd {
		args := []string{"-B", "-I", fixture, "worker", root}
		cmd := exec.CommandContext(lifetime, python, append(args, handles...)...)
		cmd.Stderr = os.Stderr
		return cmd
	}
	wrong := binding
	wrong.Generation = strings.Repeat("7", 64)
	if incorrect, err := startWindowsRelayAuthorityWorker(ctx, host.process, wrong, secret, workerCommand); !errors.Is(err, errWindowsRelayPeer) {
		if incorrect != nil {
			incorrect.stop()
		}
		t.Fatalf("worker accepted the wrong durable generation: %v", err)
	}
	worker, err := startWindowsRelayAuthorityWorker(ctx, host.process, binding, secret, workerCommand)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.stop()
	done := make(chan error, 1)
	started = true
	go func() {
		err := host.serve(worker.context, worker.exchange)
		worker.stop()
		done <- err
	}()
	if err := writeWindowsRelayWorkerFrame(input, []byte(host.name)); err != nil {
		t.Fatal(err)
	}
	scope, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeWindowsRelayWorkerFrame(input, append(secret[:], scope...)); err != nil {
		t.Fatal(err)
	}
	input.Close()
	if err := server.Wait(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, errWindowsRelayPeer) {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("named pipe was not withdrawn with its tracked Server process")
	}
	select {
	case <-worker.exited:
	default:
		t.Fatal("previous authority worker was not reaped before supervision ended")
	}
	lease := exec.CommandContext(ctx, python, "-B", "-I", fixture, "lease", root)
	if output, err := lease.CombinedOutput(); err != nil {
		t.Fatalf("new supervisor could not take the released durable lease: %v\n%s", err, output)
	}
	floor, err := os.ReadFile(filepath.Join(root, "var", "lib", "pawtalk-manager", "relay-recovery-floor.json"))
	if err != nil {
		t.Fatal(err)
	}
	var record struct {
		Authority struct {
			Committed struct {
				Revision  int
				Operation string
			}
			Pending          *json.RawMessage
			GenesisAvailable bool
		}
	}
	if err := json.Unmarshal(floor, &record); err != nil {
		t.Fatal(err)
	}
	if record.Authority.Pending != nil || record.Authority.GenesisAvailable ||
		record.Authority.Committed.Revision != 2 || record.Authority.Committed.Operation != strings.Repeat("f", 64) {
		t.Fatal("wrong checkpoint on disk after authenticated genesis, prepare and finalize")
	}
}
