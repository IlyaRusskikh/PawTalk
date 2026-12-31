package main

import (
	"context"
	"errors"
	"time"

	"golang.org/x/sys/windows"
)

type windowsRelayManagedStopState string

const (
	windowsRelayManagedStopPending     windowsRelayManagedStopState = "pending"
	windowsRelayManagedStopDrained     windowsRelayManagedStopState = "drained"
	windowsRelayManagedStopQuarantined windowsRelayManagedStopState = "quarantined"
)

var (
	errWindowsRelayManagedStopRequested = errors.New("Windows Relay managed stop requested")
	errWindowsRelayManagedDrainUnproven = errors.New("Windows Relay child and Job drain could not be verified")
	errWindowsRelayManagedRunEnded      = errors.New("Windows Relay managed run ended without a verified stop request")
	errWindowsRelayGracefulStopUnproven = errors.New("Windows Relay Server did not confirm a clean exit and empty Job")
)

type windowsRelayManagedLaunch struct {
	life     context.Context
	cancel   context.CancelCauseFunc
	done     chan struct{}
	err      error
	terminal chan windowsRelayCheckpointRequest
	status   chan windowsRelayRuntimeStatusRequest
}

// The resident owner must keep this lease for the exact run until its outcome
// is reconciled. The caller must qualify the installed artifact and policy.
func startWindowsRelayManagedLaunch(ctx context.Context, plan windowsRelayVerifiedLaunchPlan) (*windowsRelayManagedLaunch, error) {
	if !plan.validInputs() || plan.parked != nil || ctx.Err() != nil ||
		(plan.checkpoint != nil && !plan.checkpointLimits.valid()) {
		return nil, errWindowsRelayLaunchPlan
	}
	return startWindowsRelayManagedLaunchQualified(ctx, plan)
}

// Only the internal stopped F7 physical qualification may hand an already
// parked source to the live launch. The ordinary entry point above still
// rejects externally supplied parked processes.
func startWindowsRelayManagedLaunchPreverified(ctx context.Context,
	plan windowsRelayVerifiedLaunchPlan) (*windowsRelayManagedLaunch, error) {
	if ctx == nil || ctx.Err() != nil || !windowsRelayV2BudgetStartupQualified ||
		!plan.f7PhysicalPrelaunch || !plan.valid() ||
		plan.releaseCapabilities == nil || plan.releaseStartup == nil ||
		plan.checkpoint == nil || !plan.checkpointLimits.valid() {
		return nil, errWindowsRelayLaunchPlan
	}
	return startWindowsRelayManagedLaunchQualified(ctx, plan)
}

func startWindowsRelayManagedLaunchQualified(ctx context.Context,
	plan windowsRelayVerifiedLaunchPlan) (*windowsRelayManagedLaunch, error) {
	if plan.checkpoint != nil {
		plan.terminal = &windowsRelayTerminalCapture{launch: plan.checkpoint, stateBinding: plan.stateBinding,
			limits: plan.checkpointLimits, requests: make(chan windowsRelayCheckpointRequest), status: make(chan windowsRelayRuntimeStatusRequest)}
	}
	launch := superviseWindowsRelayManagedLaunch(ctx, func(ctx context.Context) (result error) {
		if plan.releaseStartup != nil {
			defer func() {
				if err := plan.releaseStartup(); err != nil {
					result = errors.Join(result, err)
				}
			}()
		}
		if plan.releaseCapabilities != nil {
			defer plan.releaseCapabilities()
		} else if plan.checkpoint != nil {
			defer plan.checkpoint.close()
		}
		return runWindowsRelayVerifiedLaunch(ctx, plan)
	})
	if plan.terminal != nil {
		launch.terminal = plan.terminal.requests
		launch.status = plan.terminal.status
	}
	return launch, nil
}

func (launch *windowsRelayManagedLaunch) captureAndStop(ctx context.Context) (string, error) {
	if launch.terminal == nil || ctx.Err() != nil {
		return "", errWindowsRelayCheckpointWorker
	}
	request := windowsRelayCheckpointRequest{ctx: ctx, reply: make(chan windowsRelayCheckpointResult, 1)}
	select {
	case launch.terminal <- request:
	case <-launch.done:
		return "", errWindowsRelayCheckpointWorker
	case <-ctx.Done():
		return "", ctx.Err()
	}
	var result windowsRelayCheckpointResult
	select {
	case result = <-request.reply:
	case <-ctx.Done():
		return "", errors.Join(errWindowsRelayCheckpointWorker, ctx.Err())
	}
	if result.err != nil {
		return "", result.err
	}
	if state, err := launch.wait(ctx); err != nil || state != windowsRelayManagedStopDrained {
		return result.operation, errors.Join(errWindowsRelayCheckpointWorker, err)
	}
	return result.operation, nil
}

func superviseWindowsRelayManagedLaunch(ctx context.Context, run func(context.Context) error) *windowsRelayManagedLaunch {
	ctx, cancel := context.WithCancelCause(ctx)
	launch := &windowsRelayManagedLaunch{life: ctx, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(launch.done)
		defer cancel(nil)
		launch.err = run(ctx)
	}()
	return launch
}

// A caller timeout does not unwind the stop or release the run's handles.
// A later caller can wait for the same exact run. Drained describes the
// processes only and does not attest to an application or backup checkpoint.
func (launch *windowsRelayManagedLaunch) stop(ctx context.Context) (windowsRelayManagedStopState, error) {
	launch.cancel(errWindowsRelayManagedStopRequested)
	return launch.wait(ctx)
}

func (launch *windowsRelayManagedLaunch) wait(ctx context.Context) (windowsRelayManagedStopState, error) {
	select {
	case <-launch.done:
	default:
		select {
		case <-launch.done:
		case <-ctx.Done():
			return windowsRelayManagedStopPending, ctx.Err()
		}
	}
	if launch.err == errWindowsRelayManagedStopRequested {
		return windowsRelayManagedStopDrained, nil
	}
	if launch.err != nil {
		return windowsRelayManagedStopQuarantined, launch.err
	}
	return windowsRelayManagedStopQuarantined, errWindowsRelayManagedRunEnded
}

func observeWindowsRelayChildDrained(process, job windows.Handle) (bool, error) {
	if process == 0 || job == 0 {
		return false, errWindowsRelayManagedDrainUnproven
	}
	state, err := windows.WaitForSingleObject(process, 0)
	if err != nil || (state != windows.WAIT_OBJECT_0 && state != uint32(windows.WAIT_TIMEOUT)) {
		return false, errors.Join(errWindowsRelayManagedDrainUnproven, err)
	}
	active, err := windowsServerJobActiveProcesses(job)
	if err != nil {
		return false, errors.Join(errWindowsRelayManagedDrainUnproven, err)
	}
	return state == windows.WAIT_OBJECT_0 && active == 0, nil
}

// Keep the launcher and authority worker alive until the same child has
// exited successfully and its whole Job is empty. Forced cleanup belongs to
// the caller and can never turn an ambiguous terminal stop into proof.
func stopWindowsRelayChildGracefully(ctx context.Context, child *windowsRelaySuspendedChild, leaseLive, authorityIntact func() bool) error {
	process := child.process.Process
	if ctx.Err() != nil || !child.resumed || child.stopInput == 0 || !leaseLive() || !authorityIntact() || !windowsRelayProcessAlive(process) {
		return errWindowsRelayGracefulStopUnproven
	}
	if err := windows.CloseHandle(child.stopInput); err != nil {
		return errors.Join(errWindowsRelayGracefulStopUnproven, err)
	}
	child.stopInput = 0
	ticks := time.NewTicker(25 * time.Millisecond)
	defer ticks.Stop()
	for {
		drained, err := observeWindowsRelayChildDrained(process, child.job)
		if err != nil || ctx.Err() != nil || !leaseLive() || !authorityIntact() {
			return errors.Join(errWindowsRelayGracefulStopUnproven, err, ctx.Err())
		}
		if drained {
			var exit uint32
			if err := windows.GetExitCodeProcess(process, &exit); err != nil || exit != 0 {
				return errors.Join(errWindowsRelayGracefulStopUnproven, err)
			}
			return nil
		}
		select {
		case <-ticks.C:
		case <-ctx.Done():
			return errors.Join(errWindowsRelayGracefulStopUnproven, ctx.Err())
		}
	}
}

func drainWindowsRelayVerifiedChild(child *windowsRelaySuspendedChild, timeout time.Duration) error {
	process, job := child.process.Process, child.job
	drained, probeErr := observeWindowsRelayChildDrained(process, job)
	if drained {
		return nil
	}
	if job == 0 || process == 0 {
		return errWindowsRelayManagedDrainUnproven
	}
	terminateErr := windows.TerminateJobObject(job, 1)
	if terminateErr != nil {
		// Release of the owning Job handle remains a fail-safe. Killing just
		// this process can never stand in for the subsequent exact Job proof.
		terminateErr = errors.Join(terminateErr, windows.TerminateProcess(process, 1))
	}
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		drained, err := observeWindowsRelayChildDrained(process, job)
		if drained {
			return nil
		}
		if !time.Now().Before(deadline) {
			return errors.Join(errWindowsRelayManagedDrainUnproven, probeErr, terminateErr, err)
		}
		<-ticker.C
	}
}
