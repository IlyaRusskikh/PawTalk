//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

type fixtureCapacityOrdinarySCM struct {
	config  mgr.Config
	status  svc.Status
	stops   int
	starts  int
	onStart func()
}

func (s *fixtureCapacityOrdinarySCM) Config() (mgr.Config, error) { return s.config, nil }
func (s *fixtureCapacityOrdinarySCM) Query() (svc.Status, error)  { return s.status, nil }
func (s *fixtureCapacityOrdinarySCM) Control(command svc.Cmd) (svc.Status, error) {
	if command != svc.Stop || s.status.State != svc.Running {
		return s.status, errWindowsRelayCapacityOrdinaryRestart
	}
	s.stops++
	s.status = svc.Status{State: svc.Stopped}
	return s.status, nil
}
func (s *fixtureCapacityOrdinarySCM) Start(args ...string) error {
	if len(args) != 0 || s.status.State != svc.Stopped {
		return errWindowsRelayCapacityOrdinaryRestart
	}
	s.starts++
	s.status = svc.Status{State: svc.Running, ProcessId: 92, Accepts: svc.AcceptStop}
	if s.onStart != nil {
		s.onStart()
	}
	return nil
}

func fixtureCapacityOrdinaryService(t *testing.T) (*fixtureCapacityOrdinarySCM, string, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "PawTalk Test")
	launcher := filepath.Join(t.TempDir(), "PawTalk Manager.exe")
	return &fixtureCapacityOrdinarySCM{config: mgr.Config{
		ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:        windows.SERVICE_DEMAND_START,
		ServiceStartName: "NT AUTHORITY\\LocalService",
		BinaryPathName:   windows.ComposeCommandLine([]string{launcher, "--service", "server", root}),
		SidType:          windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}, status: svc.Status{State: svc.Running, ProcessId: 91, Accepts: svc.AcceptStop}}, launcher, root
}

func TestWindowsRelayCapacityOrdinaryRestartAfterPartialMarker(t *testing.T) {
	s, launcher, root := fixtureCapacityOrdinaryService(t)
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	if err := os.MkdirAll(control, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(control, windowsRelayHostCutoverFilename), []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	preflightCalled, oldExited, newPublished := false, false, false
	s.onStart = func() { newPublished = true }
	err := transitionWindowsRelayCapacityOrdinarySCM(t.Context(), s, launcher, root, 91,
		func() error { oldExited = true; return nil },
		func() error {
			if !oldExited {
				t.Fatal("preflight before old process exited")
			}
			preflightCalled = true
			checked, err := prepareWindowsOrdinaryServerStart(root, func(string) error { return nil })
			if !checked {
				t.Fatal("partial cutover did not require Community-only preflight")
			}
			return err
		},
		func() bool { return newPublished })
	if err != nil || !preflightCalled || s.stops != 1 || s.starts != 1 {
		t.Fatalf("Community-only restart after partial marker: %v, preflight=%v, stops=%d, starts=%d", err, preflightCalled, s.stops, s.starts)
	}
}

func TestWindowsRelayCapacityOrdinaryRestartPreflightFailureLeavesStopped(t *testing.T) {
	s, launcher, root := fixtureCapacityOrdinaryService(t)
	denied := errors.New("Community-only artifact unverified")
	err := transitionWindowsRelayCapacityOrdinarySCM(context.Background(), s, launcher, root, 91,
		func() error { return nil }, func() error { return denied }, func() bool { return true })
	if !errors.Is(err, errWindowsRelayCapacityOrdinaryRestart) || s.stops != 1 || s.starts != 0 {
		t.Fatalf("unverified restart proceeded: %v, stops=%d, starts=%d", err, s.stops, s.starts)
	}
}

func TestWindowsRelayCapacityStopDoesNotNeedOperatorProof(t *testing.T) {
	s, launcher, root := fixtureCapacityOrdinaryService(t)
	oldExited := false
	err := stopWindowsRelayCapacityOldSCM(t.Context(), s, launcher, root, 91, func() error { oldExited = true; return nil })
	if err != nil || !oldExited || s.stops != 1 || s.starts != 0 {
		t.Fatalf("exact old stop required proof or restarted: %v, exited=%v, stops=%d, starts=%d", err, oldExited, s.stops, s.starts)
	}
	if err := transitionWindowsRelayCapacityOrdinarySCM(t.Context(), s, launcher, root, 91,
		func() error { return nil }, func() error { return nil }, func() bool { return true }); err != nil || s.stops != 1 || s.starts != 1 {
		t.Fatalf("stopped exact old process could not transition to Community: %v, stops=%d, starts=%d", err, s.stops, s.starts)
	}
	foreign, launcher2, root2 := fixtureCapacityOrdinaryService(t)
	foreign.status.ProcessId = 96
	if err := stopWindowsRelayCapacityOldSCM(t.Context(), foreign, launcher2, root2, 91, func() error { return nil }); !errors.Is(err, errWindowsRelayCapacityOrdinaryRestart) || foreign.stops != 0 {
		t.Fatalf("foreign PID was stopped: %v, %d", err, foreign.stops)
	}
}

func TestWindowsRelayCapacityNativeRestartRequiresCompleteLineage(t *testing.T) {
	root := t.TempDir()
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	if err := os.MkdirAll(control, 0700); err != nil {
		t.Fatal(err)
	}
	if windowsRelayCapacityNativeRestartExpected(root) {
		t.Fatal("virgin state expected native")
	}
	if err := os.WriteFile(filepath.Join(control, windowsRelayHostCutoverFilename), []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if windowsRelayCapacityNativeRestartExpected(root) {
		t.Fatal("marker-only state expected native")
	}
	if err := os.Mkdir(filepath.Join(control, windowsRelayFloorKeyDirectory), 0700); err != nil {
		t.Fatal(err)
	}
	if windowsRelayCapacityNativeRestartExpected(root) {
		t.Fatal("marker/key without lineage expected native")
	}
	if err := os.WriteFile(filepath.Join(control, windowsRelayFloorLineageFilename), []byte("lineage"), 0600); err != nil {
		t.Fatal(err)
	}
	if !windowsRelayCapacityNativeRestartExpected(root) {
		t.Fatal("complete marker/key/lineage not recognized")
	}
}

func TestWindowsRelayCapacityRestartWaitsForExchangeCompletion(t *testing.T) {
	active := &windowsRelayPinnedCommunitySession{
		cutoverCommitted: make(chan struct{}), cutoverAttempt: make(chan struct{}), cutoverExchangeDone: make(chan struct{}),
		cutoverReadySigned: make(chan struct{}), cutoverReadyDone: make(chan struct{}), sessionEnded: make(chan struct{}),
	}
	restarted := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		awaitWindowsRelayCapacityRestart(t.Context(), active, time.Second, time.Second, func() { close(restarted) })
	}()
	active.markCutoverExchangeDone() // An earlier unrelated exchange is not a quiesce receipt.
	select {
	case <-restarted:
		t.Fatal("restarted before cutover")
	default:
	}
	active.markCutoverAttempt()
	select {
	case <-restarted:
		t.Fatal("stopped old process before signed reply was drained")
	default:
	}
	active.markCutoverExchangeDone()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("restart watcher did not complete")
	}
	select {
	case <-restarted:
	default:
		t.Fatal("verified exchange did not trigger restart")
	}
}

func TestWindowsRelayCapacityRestartAfterTornExchange(t *testing.T) {
	active := &windowsRelayPinnedCommunitySession{
		cutoverCommitted: make(chan struct{}), cutoverAttempt: make(chan struct{}), cutoverExchangeDone: make(chan struct{}),
		cutoverReadySigned: make(chan struct{}), cutoverReadyDone: make(chan struct{}), sessionEnded: make(chan struct{}),
	}
	active.markCutoverAttempt()
	close(active.sessionEnded)
	restarted := false
	awaitWindowsRelayCapacityRestart(t.Context(), active, time.Millisecond, time.Millisecond, func() { restarted = true })
	if !restarted {
		t.Fatal("torn marker left old service running")
	}
}

func TestWindowsRelayCapacityReadyWithoutQuiesceRetiresOldProcess(t *testing.T) {
	active := &windowsRelayPinnedCommunitySession{
		cutoverCommitted: make(chan struct{}), cutoverAttempt: make(chan struct{}), cutoverExchangeDone: make(chan struct{}),
		cutoverReadySigned: make(chan struct{}), cutoverReadyDone: make(chan struct{}), sessionEnded: make(chan struct{}),
	}
	active.markCutoverReadySigned()
	active.markCutoverExchangeDone()
	restarted := false
	awaitWindowsRelayCapacityRestart(t.Context(), active, time.Millisecond, time.Millisecond, func() { restarted = true })
	if !restarted {
		t.Fatal("signed ready without quiesce left old process running")
	}
}

func TestWindowsRelayCapacitySlowQuiesceKeepsOldProcessUntilCommitReturns(t *testing.T) {
	active := &windowsRelayPinnedCommunitySession{
		cutoverAttempt: make(chan struct{}), cutoverExchangeDone: make(chan struct{}),
		cutoverReadySigned: make(chan struct{}), cutoverReadyDone: make(chan struct{}), sessionEnded: make(chan struct{}),
	}
	active.markCutoverAttempt()
	restarted := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		awaitWindowsRelayCapacityRestart(t.Context(), active, time.Second, 200*time.Millisecond,
			func() { close(restarted) })
	}()
	select {
	case <-restarted:
		t.Fatal("old process stopped before the slow Host commit completed")
	case <-time.After(40 * time.Millisecond):
	}
	active.markCutoverExchangeDone()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("completed quiesce did not release the restart watcher")
	}
	select {
	case <-restarted:
	default:
		t.Fatal("completed quiesce did not retire the old process")
	}
}
