package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

type windowsRelayFixtureCheckpoint struct {
	Revision  int    `json:"revision"`
	Operation string `json:"operation"`
	Digest    string `json:"digest"`
}

func TestWindowsRelayManagedLaunchUsesDurableAuthorityAndServerVerifier(t *testing.T) {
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
	root := t.TempDir()
	serverDir := filepath.Join(root, "fixture-server")
	if err := os.Mkdir(serverDir, 0700); err != nil {
		t.Fatal(err)
	}
	binding := windowsRelayWorkerBinding{Project: "pawtalk-012345abcdef", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("1", 32)}
	bootstrapScope, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	operation := strings.Repeat("d", 64)
	helper := "-test.run=^TestWindowsRelayManagedStartupFixture$"
	planCtx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	plan := exec.CommandContext(planCtx, exe, helper, "--", "plan", string(bootstrapScope), operation, serverDir)
	if output, err := plan.CombinedOutput(); err != nil {
		t.Fatalf("Server genesis planner failed: %v\n%s", err, output)
	}
	checkpoint, err := os.ReadFile(filepath.Join(serverDir, "fixture-genesis-plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	var expected windowsRelayFixtureCheckpoint
	if err := json.Unmarshal(checkpoint, &expected); err != nil || expected.Operation != operation || expected.Revision != 1 {
		t.Fatalf("invalid Server genesis plan: %v", err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	descriptor, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;GA;;;" + sid + ")")
	if err != nil {
		t.Fatal(err)
	}
	for _, launch := range []struct {
		name      string
		genesis   string
		runtimeID string
		key       [32]byte
		wrongKey  bool
	}{
		{"genesis", operation, strings.Repeat("1", 32), [32]byte{12, 34}, false},
		{"restart-with-wrong-key", "", strings.Repeat("2", 32), [32]byte{34, 56}, true},
		{"restart", "", strings.Repeat("3", 32), [32]byte{56, 78}, false},
	} {
		if !t.Run(launch.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 14*time.Second)
			defer cancel()
			scope := binding
			scope.RuntimeID = launch.runtimeID
			raw, err := json.Marshal(scope)
			if err != nil {
				t.Fatal(err)
			}
			report := filepath.Join(serverDir, "fixture-server-proof.json")
			if err := os.Remove(report); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			child, err := createWindowsRelaySuspendedChild(exe, func(inherited windows.Handle) []string {
				return []string{helper, "--", "verify", strconv.FormatUint(uint64(inherited), 10), string(raw), launch.genesis, serverDir}
			}, serverDir, nil, 0, descriptor)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if windowsRelayProcessAlive(child.process.Process) {
					_ = windows.TerminateProcess(child.process.Process, 1)
					_, _ = windows.WaitForSingleObject(child.process.Process, 3000)
				}
				child.close()
			}()
			// Same-account bridge for this isolated fixture. The production
			// constructor still requires the installed service identity.
			host, err := bindWindowsRelayHostPipe(child.process.Process, descriptor)
			if err != nil {
				t.Fatal(err)
			}
			worker, err := startWindowsRelayAuthorityWorker(ctx, host.process, scope, launch.key,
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
			done := make(chan error, 1)
			go func() {
				err := host.serve(worker.context, worker.exchange)
				worker.stop()
				done <- err
			}()
			key := launch.key
			if launch.wrongKey {
				key[0] ^= 1
			}
			if err := child.resume(host.name, key); err != nil {
				t.Fatal(err)
			}
			waiting, err := windows.WaitForSingleObject(child.process.Process, 11000)
			var exit uint32
			if err != nil || waiting != windows.WAIT_OBJECT_0 {
				t.Fatalf("isolated Server did not stop: %d, %v", waiting, err)
			}
			if err := windows.GetExitCodeProcess(child.process.Process, &exit); err != nil || exit != 0 {
				t.Fatalf("isolated Server verifier failed: %d, %v", exit, err)
			}
			select {
			case err := <-done:
				if err != nil && !errors.Is(err, errWindowsRelayPeer) {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("named pipe service or authority worker outlived its Server launch")
			}
			result, err := os.ReadFile(report)
			if err != nil {
				t.Fatal(err)
			}
			var proof struct {
				Denied bool
				Head   windowsRelayFixtureCheckpoint
			}
			if err := json.Unmarshal(result, &proof); err != nil || proof.Head != expected || proof.Denied != launch.wrongKey {
				t.Fatalf("unexpected Server verification result: %q, %v", result, err)
			}
			floor, err := os.ReadFile(filepath.Join(root, "var", "lib", "pawtalk-manager", "relay-recovery-floor.json"))
			if err != nil {
				t.Fatal(err)
			}
			var record struct {
				Authority struct {
					Committed        windowsRelayFixtureCheckpoint
					Pending          *json.RawMessage
					GenesisAvailable bool
				}
			}
			if err := json.Unmarshal(floor, &record); err != nil || record.Authority.Committed != expected ||
				record.Authority.GenesisAvailable || record.Authority.Pending != nil {
				t.Fatalf("durable Manager checkpoint does not match the Server: %v", err)
			}
		}) {
			return
		}
	}
}
