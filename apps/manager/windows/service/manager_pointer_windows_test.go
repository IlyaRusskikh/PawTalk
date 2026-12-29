package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const (
	testCurrentManagerPointer  = `{"version":"0.16.0"}`
	testPreviousManagerPointer = `{"version":"0.15.0"}`
)

func windowsManagerPointerFixture(t *testing.T) (root, control, agent string) {
	t.Helper()
	root = t.TempDir()
	control = filepath.Join(root, "var", "lib", "pawtalk-manager")
	agent = filepath.Join(root, "opt", "pawtalk-manager")
	for _, dir := range []string{control, agent} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(agent, "current.json"), []byte(testCurrentManagerPointer), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agent, "previous.json"), []byte(testPreviousManagerPointer), 0600); err != nil {
		t.Fatal(err)
	}
	return root, control, agent
}

func assertWindowsManagerPointers(t *testing.T, agent, current string) {
	t.Helper()
	for _, file := range []struct{ name, want string }{
		{"current.json", current},
		{"previous.json", testPreviousManagerPointer},
	} {
		got, err := os.ReadFile(filepath.Join(agent, file.name))
		if err != nil || string(got) != file.want {
			t.Fatalf("%s changed unexpectedly: %q, %v", file.name, got, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(agent, ".fallback.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected fallback pointer: %v", err)
	}
}

func TestWindowsManagerPointerRejectsRetainedRelayEvidenceBeforeProbing(t *testing.T) {
	for _, file := range []string{
		"relay-deny-policy-activated-v1.json",
		"relay-deny-policy-v1.json",
		"relay-deny-policy-key-v1",
		"relay-recovery-floor.json",
		"relay-host-authority-cutover-v1.json",
		windowsRelayFloorLineageFilename,
		"relay-community-only-bridge-v1.json",
		"relay-recovery-provisioned.json",
		"relay-final-checkpoint.sqlite",
		"relay-reset-operation.json",
		"relay-reset-protected-scope.json",
		"relay-reset-community-handoff-v1.json",
		"relay-restore-receipt.json",
		"relay-capacity.key",
		windowsRelayCapacityOperatorIntentFile,
		windowsRelayCapacityRuntimeReboundFile,
		windowsRelayCapacityFirstIntentFile,
		"relay-capacity-policy.journal",
		"relay-capacity-head.journal",
		"relay-capacity-authority-anchor.journal",
	} {
		t.Run(file, func(t *testing.T) {
			root, control, agent := windowsManagerPointerFixture(t)
			if err := os.WriteFile(filepath.Join(control, file), []byte("partial evidence"), 0600); err != nil {
				t.Fatal(err)
			}
			script, err := selectWindowsManagerRuntime(root, func(string) bool {
				t.Fatal("retained Relay evidence allowed a historical Manager self-test")
				return false
			})
			if script != "" || !errors.Is(err, errWindowsManagerPointerFenced) {
				t.Fatalf("unexpected historical Manager selection: %q, %v", script, err)
			}
			assertWindowsManagerPointers(t, agent, testCurrentManagerPointer)
		})
	}
}

func TestWindowsManagerPointerRejectsIndependentHostRoots(t *testing.T) {
	for _, name := range []string{"pawtalk-relay-capacity-witness", "pawtalk-relay-capacity-command", "pawtalk-relay-capacity-schema", "pawtalk-host-identity"} {
		t.Run(name, func(t *testing.T) {
			root, control, agent := windowsManagerPointerFixture(t)
			if err := os.Mkdir(filepath.Join(filepath.Dir(control), name), 0700); err != nil {
				t.Fatal(err)
			}
			script, err := selectWindowsManagerRuntime(root, func(string) bool {
				t.Fatal("partial Host migration allowed a historical Manager self-test")
				return false
			})
			if script != "" || !errors.Is(err, errWindowsManagerPointerFenced) {
				t.Fatalf("historical Manager selected with independent Host root: %q, %v", script, err)
			}
			assertWindowsManagerPointers(t, agent, testCurrentManagerPointer)
		})
	}
}

func TestWindowsManagerPointerRejectsPartialHostKeyDirectory(t *testing.T) {
	root, control, agent := windowsManagerPointerFixture(t)
	if err := os.Mkdir(filepath.Join(control, windowsRelayFloorKeyDirectory), 0700); err != nil {
		t.Fatal(err)
	}
	script, err := selectWindowsManagerRuntime(root, func(string) bool {
		t.Fatal("partial Host key creation allowed a historical Manager self-test")
		return false
	})
	if script != "" || !errors.Is(err, errWindowsManagerPointerFenced) {
		t.Fatalf("historical Manager selected after partial key creation: %q, %v", script, err)
	}
	assertWindowsManagerPointers(t, agent, testCurrentManagerPointer)
}

func TestWindowsManagerPointerRejectsUncertainRelayEvidence(t *testing.T) {
	script, err := selectWindowsManagerRuntime(t.TempDir()+"\x00", func(string) bool {
		t.Fatal("uncertain evidence allowed a historical Manager self-test")
		return false
	})
	var pathErr *os.PathError
	if script != "" || !errors.As(err, &pathErr) || pathErr.Op != "Lstat" {
		t.Fatalf("invalid evidence path did not block selection: %q, %v", script, err)
	}
}

func TestWindowsManagerPointerRetainsLegacySelectionWithoutRelayEvidence(t *testing.T) {
	root, _, agent := windowsManagerPointerFixture(t)
	versions := filepath.Join(agent, "versions")
	current := filepath.Join(versions, "0.16.0", "manager", "pawtalkctl")
	previous := filepath.Join(versions, "0.15.0", "manager", "pawtalkctl")
	var probes []string
	script, err := selectWindowsManagerRuntime(root, func(path string) bool {
		probes = append(probes, path)
		return true
	})
	if err != nil || script != current || !slices.Equal(probes, []string{current}) {
		t.Fatalf("ordinary Manager selection = %q, %v, probes %q", script, err, probes)
	}
	assertWindowsManagerPointers(t, agent, testCurrentManagerPointer)
	probes = nil
	script, err = selectWindowsManagerRuntime(root, func(path string) bool {
		probes = append(probes, path)
		return path == previous
	})
	if err == nil || script != "" || !slices.Equal(probes, []string{current, previous}) {
		t.Fatalf("ordinary Manager fallback = %q, %v, probes %q", script, err, probes)
	}
	assertWindowsManagerPointers(t, agent, testPreviousManagerPointer)
}

func TestWindowsManagerPointerRechecksBeforePublishingFallback(t *testing.T) {
	for _, file := range []string{"relay-deny-policy-v1.json", "relay-recovery-floor.json"} {
		t.Run(file, func(t *testing.T) {
			root, control, agent := windowsManagerPointerFixture(t)
			calls := 0
			script, err := selectWindowsManagerRuntime(root, func(string) bool {
				calls++
				if calls == 1 {
					return false
				}
				if err := os.WriteFile(filepath.Join(control, file), nil, 0600); err != nil {
					t.Fatal(err)
				}
				return true
			})
			if script != "" || !errors.Is(err, errWindowsManagerPointerFenced) || calls != 2 {
				t.Fatalf("fallback ignored new Relay evidence: %q, %v, probes %d", script, err, calls)
			}
			assertWindowsManagerPointers(t, agent, testCurrentManagerPointer)
		})
	}
}
