//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

var errWindowsRelayCapacityOrdinaryRestart = errors.New("Windows Community-only SCM restart was not verified")

type windowsRelayCapacityOrdinarySCM interface {
	Config() (mgr.Config, error)
	Query() (svc.Status, error)
	Control(svc.Cmd) (svc.Status, error)
	Start(...string) error
}

// The old ordinary wrapper is pinned independently of its name. A changed
// registration or PID is never stopped as if it were the approved process.
func transitionWindowsRelayCapacityOrdinarySCM(ctx context.Context, service windowsRelayCapacityOrdinarySCM,
	launcher, root string, oldPID uint32, waitOld func() error,
	preflight func() error, verifyNew func() bool) error {
	if ctx == nil || ctx.Err() != nil || service == nil || oldPID == 0 || waitOld == nil ||
		preflight == nil || verifyNew == nil {
		return errWindowsRelayCapacityOrdinaryRestart
	}
	initial, err := service.Config()
	if err != nil || verifyWindowsRelayServiceConfig(initial, launcher, root) != nil {
		return errWindowsRelayCapacityOrdinaryRestart
	}
	status, err := service.Query()
	if err != nil || !(status.State == svc.Running && status.ProcessId == oldPID && status.Accepts&svc.AcceptStop != 0 ||
		status.State == svc.Stopped && status.ProcessId == 0) {
		return errWindowsRelayCapacityOrdinaryRestart
	}
	if status.State == svc.Running {
		if err := waitServiceStopped(service.Query, func() error {
			current, err := service.Query()
			if err != nil || current.State != svc.Running || current.ProcessId != oldPID ||
				ctx.Err() != nil {
				return errWindowsRelayCapacityOrdinaryRestart
			}
			_, err = service.Control(svc.Stop)
			return err
		}, 40*time.Second); err != nil {
			return errWindowsRelayCapacityOrdinaryRestart
		}
	}
	if ctx.Err() != nil || waitOld() != nil {
		return errWindowsRelayCapacityOrdinaryRestart
	}
	// The protected Community-only preflight checks the exact installed image
	// and publishes the one-way bridge before SCM can launch the new process.
	if err := preflight(); err != nil || ctx.Err() != nil {
		return errWindowsRelayCapacityOrdinaryRestart
	}
	latest, err := service.Config()
	if err != nil || verifyWindowsRelayServiceConfig(latest, launcher, root) != nil ||
		latest.BinaryPathName != initial.BinaryPathName || latest.ServiceStartName != initial.ServiceStartName ||
		latest.SidType != initial.SidType || latest.StartType != initial.StartType {
		return errWindowsRelayCapacityOrdinaryRestart
	}
	status, err = service.Query()
	if err != nil || status.State != svc.Stopped || status.ProcessId != 0 || ctx.Err() != nil ||
		service.Start() != nil {
		return errWindowsRelayCapacityOrdinaryRestart
	}
	deadline := time.NewTimer(20 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for ctx.Err() == nil {
		state, err := service.Query()
		if err == nil && state.State == svc.Running && state.ProcessId != 0 && state.ProcessId != oldPID &&
			verifyNew() {
			return nil
		}
		select {
		case <-ctx.Done():
			return errWindowsRelayCapacityOrdinaryRestart
		case <-deadline.C:
			return errWindowsRelayCapacityOrdinaryRestart
		case <-tick.C:
		}
	}
	return errWindowsRelayCapacityOrdinaryRestart
}

// A completed or torn negative marker must retire the old process. The
// exchange callback runs after the response has been written and the pipe
// disconnected; the timeout covers an interrupted exchange without leaving
// an unfenced old Server running indefinitely.
func (owner *windowsRelayResidentOwner) awaitCapacityOrdinaryRestart(active *windowsRelayPinnedCommunitySession) {
	if owner == nil || active == nil {
		return
	}
	defer active.closeCutoverWrapper()
	// A quiesce handler may spend up to 30 seconds committing the negative
	// marker, protected key and lineage. Do not kill its pinned Server while
	// that handler still needs a live F/policy proof. The extra margin covers
	// the five-second pipe exchange and scheduling delay.
	awaitWindowsRelayCapacityRestart(context.Background(), active, 10*time.Second, 40*time.Second, func() {
		owner.capacityCutoverStatus.Store(windowsRelayCutoverStopping)
		if owner.retireCapacityOldSCM(active) != nil {
			owner.capacityCutoverStatus.Store(windowsRelayCutoverStopUnverified)
			return
		}
		owner.capacityCutoverStatus.Store(windowsRelayCutoverOldStopped)
		if owner.completeCapacityOrdinaryRestart(active, active.operatorProof.Load()) != nil {
			owner.capacityCutoverStatus.Store(windowsRelayCutoverRestartUnverified)
			return
		}
		owner.capacityCutoverStatus.Store(windowsRelayCutoverCommunityRunning)
	})
}

func (owner *windowsRelayResidentOwner) retireCapacityOldSCM(active *windowsRelayPinnedCommunitySession) error {
	if owner == nil || active == nil {
		return errWindowsRelayCapacityOrdinaryRestart
	}
	active.mu.RLock()
	pid, pinned := active.cutoverPID, active.cutoverWrapper
	active.mu.RUnlock()
	if pid == 0 || pinned == 0 {
		return errWindowsRelayCapacityOrdinaryRestart
	}
	// The wrapper image and PID were checked when this independent handle was
	// pinned. The stop helper rechecks SCM's current PID and waits this handle.
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return errWindowsRelayCapacityOrdinaryRestart
	}
	defer windows.CloseServiceHandle(scm)
	name := serviceName("server", owner.root)
	handle, err := windows.OpenService(scm, wide(name), windows.SERVICE_QUERY_CONFIG|
		windows.SERVICE_QUERY_STATUS|windows.SERVICE_STOP)
	if err != nil {
		return errWindowsRelayCapacityOrdinaryRestart
	}
	service := &mgr.Service{Name: name, Handle: handle}
	defer service.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return stopWindowsRelayCapacityOldSCM(ctx, service, executable(), owner.root, pid,
		func() error { return (&serviceProcess{handle: pinned}).wait(10 * time.Second) })
}

func stopWindowsRelayCapacityOldSCM(ctx context.Context, service windowsRelayCapacityOrdinarySCM,
	launcher, root string, oldPID uint32, waitOld func() error) error {
	if ctx == nil || ctx.Err() != nil || service == nil || oldPID == 0 || waitOld == nil {
		return errWindowsRelayCapacityOrdinaryRestart
	}
	config, err := service.Config()
	if err != nil || verifyWindowsRelayServiceConfig(config, launcher, root) != nil {
		return errWindowsRelayCapacityOrdinaryRestart
	}
	status, err := service.Query()
	if err != nil {
		return errWindowsRelayCapacityOrdinaryRestart
	}
	if status.State == svc.Running && status.ProcessId == oldPID && status.Accepts&svc.AcceptStop != 0 {
		if err := waitServiceStopped(service.Query, func() error {
			state, err := service.Query()
			if err != nil || state.State != svc.Running || state.ProcessId != oldPID || ctx.Err() != nil {
				return errWindowsRelayCapacityOrdinaryRestart
			}
			_, err = service.Control(svc.Stop)
			return err
		}, 40*time.Second); err != nil {
			return errWindowsRelayCapacityOrdinaryRestart
		}
	} else if status.State != svc.Stopped || status.ProcessId != 0 {
		return errWindowsRelayCapacityOrdinaryRestart
	}
	if ctx.Err() != nil || waitOld() != nil {
		return errWindowsRelayCapacityOrdinaryRestart
	}
	return nil
}

func awaitWindowsRelayCapacityRestart(ctx context.Context, active *windowsRelayPinnedCommunitySession,
	readyLimit, exchangeLimit time.Duration, restart func()) {
	if ctx == nil || active == nil || active.cutoverAttempt == nil || active.cutoverExchangeDone == nil ||
		active.cutoverReadySigned == nil || active.cutoverReadyDone == nil ||
		active.sessionEnded == nil || readyLimit <= 0 || exchangeLimit <= 0 || restart == nil {
		return
	}
	select {
	case <-active.cutoverAttempt:
	case <-active.cutoverReadyDone:
		readyWindow := time.NewTimer(readyLimit)
		select {
		case <-active.cutoverAttempt:
		case <-readyWindow.C:
		case <-active.sessionEnded:
		case <-ctx.Done():
			readyWindow.Stop()
			return
		}
		readyWindow.Stop()
	case <-active.sessionEnded:
		select {
		case <-active.cutoverAttempt:
		case <-active.cutoverReadySigned:
		default:
			return
		}
	case <-ctx.Done():
		return
	}
	select {
	case <-active.cutoverAttempt:
		timer := time.NewTimer(exchangeLimit)
		defer timer.Stop()
		select {
		case <-active.cutoverExchangeDone:
		case <-timer.C:
		case <-ctx.Done():
			return
		}
	default:
	}
	restart()
}

func (owner *windowsRelayResidentOwner) completeCapacityOrdinaryRestart(active *windowsRelayPinnedCommunitySession,
	proof *windowsRelayCapacityOperatorProof) error {
	if owner == nil || active == nil || proof == nil || owner.life.Err() != nil ||
		!windowsRelayCapacitySameInstalledPlan(active.plan, proof.plan) {
		return errWindowsRelayCapacityOrdinaryRestart
	}
	ctx, cancel := context.WithTimeout(owner.life, 90*time.Second)
	defer cancel()
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return errWindowsRelayCapacityOrdinaryRestart
	}
	defer windows.CloseServiceHandle(scm)
	name := serviceName("server", owner.root)
	handle, err := windows.OpenService(scm, wide(name), windows.SERVICE_QUERY_CONFIG|
		windows.SERVICE_QUERY_STATUS|windows.SERVICE_STOP|windows.SERVICE_START)
	if err != nil {
		return errWindowsRelayCapacityOrdinaryRestart
	}
	service := &mgr.Service{Name: name, Handle: handle}
	defer service.Close()
	active.mu.RLock()
	pid := active.cutoverPID
	pinned := active.cutoverWrapper
	active.mu.RUnlock()
	if pinned == 0 || pid == 0 {
		return errWindowsRelayCapacityOrdinaryRestart
	}
	// The exact image was checked before Stop; the handle may now refer to an
	// exited process, where QueryFullProcessImageName is no longer reliable.
	return transitionWindowsRelayCapacityOrdinarySCM(ctx, service, executable(), owner.root, pid,
		func() error { return (&serviceProcess{handle: pinned}).wait(10 * time.Second) },
		func() error { return windowsCommunityStartPreflight(owner.root) },
		func() bool {
			state, err := service.Query()
			if err != nil || state.State != svc.Running || state.ProcessId == 0 || state.ProcessId == pid {
				return false
			}
			wrapper, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE,
				false, state.ProcessId)
			if err != nil {
				return false
			}
			defer windows.CloseHandle(wrapper)
			if !windowsRelayProcessAlive(wrapper) || !windowsRelayMatchesImage(wrapper, executable()) {
				return false
			}
			again, err := service.Query()
			if err != nil || again.State != svc.Running || again.ProcessId != state.ProcessId {
				return false
			}
			if !windowsRelayCapacityNativeRestartExpected(owner.root) {
				// A partial or rejected cutover cannot publish a native Host
				// session. The exact qualified SCM wrapper may still run
				// Community-only; retained intent keeps Relay closed.
				return true
			}
			newActive := owner.communityCurrent.Load()
			if newActive == nil || newActive == active || !newActive.plan.native || !newActive.live() ||
				newActive.plan.imageSHA256 != proof.plan.imageSHA256 ||
				newActive.plan.binding.Project != proof.plan.binding.Project ||
				newActive.plan.binding.RelayID != proof.plan.binding.RelayID ||
				newActive.plan.binding.Generation != proof.plan.binding.Generation {
				return false
			}
			return true
		})
}

func windowsRelayCapacityNativeRestartExpected(root string) bool {
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	for _, name := range []string{windowsRelayHostCutoverFilename, windowsRelayFloorLineageFilename} {
		if _, err := os.Lstat(filepath.Join(control, name)); err != nil {
			return false
		}
	}
	if _, err := os.Lstat(filepath.Join(control, windowsRelayFloorKeyDirectory)); err != nil {
		return false
	}
	return true
}
