package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsCommunityStartStateEvidence(t *testing.T) {
	for _, test := range []struct {
		name               string
		runtime, installed string
		wantEvidence       bool
		wantError          bool
	}{
		{name: "both absent"},
		{name: "ordinary selection", runtime: `{"state":{"relayRecoveryActivated":false}}`, installed: `{"version":"1.0.0"}`},
		{name: "runtime activation", runtime: `{"state":{"relayRecoveryActivated":true}}`, wantEvidence: true},
		{name: "runtime restore", runtime: `{"state":{"relayRoomRestoreOperation":null}}`, wantEvidence: true},
		{name: "installed activation", runtime: `{"state":{}}`, installed: `{"relayRecoveryActivated":null}`, wantEvidence: true},
		{name: "installed restore", installed: `{"relayRoomRestoreOperation":"retained"}`, wantEvidence: true},
		{name: "runtime state absent", runtime: `{}`, wantError: true},
		{name: "ambiguous activation", runtime: `{"state":{"relayRecoveryActivated":true,"relayRecoveryActivated":false}}`, wantError: true},
		{name: "corrupt installation", installed: `{`, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			state, err := windowsCommunityStartStateEvidence(t.TempDir(), func(name string, limit int64) ([]byte, error) {
				var raw string
				switch filepath.Base(name) {
				case "runtime.json":
					raw = test.runtime
					if limit != 4*1024*1024+65536 {
						t.Fatalf("unexpected runtime read limit: %d", limit)
					}
				case "installed.json":
					raw = test.installed
					if limit != 4*1024*1024 {
						t.Fatalf("unexpected installation read limit: %d", limit)
					}
				default:
					t.Fatalf("unexpected state read: %s", name)
				}
				if raw == "" {
					return nil, os.ErrNotExist
				}
				return []byte(raw), nil
			})
			if state != test.wantEvidence || (err != nil) != test.wantError {
				t.Fatalf("state evidence = %v, %v; want evidence=%v error=%v", state, err, test.wantEvidence, test.wantError)
			}
		})
	}
}

func TestWindowsCommunityStartPreflightOnlyRunsForRetainedEvidence(t *testing.T) {
	root, control, agent := windowsManagerPointerFixture(t)
	calls := 0
	var refused error
	preflight := func(candidate string) error {
		if candidate != root {
			t.Fatalf("preflight used the wrong installation: %q", candidate)
		}
		calls++
		return refused
	}
	if checked, err := prepareWindowsOrdinaryServerStart(root, preflight); checked || err != nil || calls != 0 {
		t.Fatalf("legacy start unexpectedly required preflight: %v, %v, calls=%d", checked, err, calls)
	}
	for _, file := range []string{"relay-recovery-floor.json", "relay-deny-policy-v1.json", "relay-community-only-bridge-v1.json"} {
		t.Run(file, func(t *testing.T) {
			marker := filepath.Join(control, file)
			if err := os.WriteFile(marker, []byte("retained evidence"), 0600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := os.Remove(marker); err != nil {
					t.Fatal(err)
				}
			})
			before := calls
			refused = nil
			if checked, err := prepareWindowsOrdinaryServerStart(root, preflight); !checked || err != nil || calls != before+1 {
				t.Fatalf("compatible Community start was not accepted: %v, %v, calls=%d", checked, err, calls-before)
			}
			refused = errors.New("incompatible verified artifact")
			if checked, err := prepareWindowsOrdinaryServerStart(root, preflight); checked ||
				!errors.Is(err, refused) || !errors.Is(err, errWindowsCommunityStartUnverified) || calls != before+2 {
				t.Fatalf("preflight failure allowed Community start: %v, %v, calls=%d", checked, err, calls-before)
			}
			refused = context.DeadlineExceeded
			if checked, err := prepareWindowsOrdinaryServerStart(root, preflight); checked ||
				!errors.Is(err, errWindowsCommunityStartTimeout) || errors.Is(err, errWindowsCommunityStartUnverified) || calls != before+3 {
				t.Fatalf("preflight deadline allowed Community start: %v, %v, calls=%d", checked, err, calls-before)
			}
			assertWindowsManagerPointers(t, agent, testCurrentManagerPointer)
		})
	}
}

func TestWindowsCommunityStartPreflightDeniesUncertainEvidence(t *testing.T) {
	checked, err := prepareWindowsOrdinaryServerStart(t.TempDir()+"\x00", func(string) error {
		t.Fatal("uncertain evidence allowed a controller process to start")
		return nil
	})
	var pathErr *os.PathError
	if checked || !errors.Is(err, errWindowsCommunityStartUnverified) || !errors.As(err, &pathErr) || pathErr.Op != "Lstat" {
		t.Fatalf("invalid evidence path did not block start: %v, %v", checked, err)
	}
}
