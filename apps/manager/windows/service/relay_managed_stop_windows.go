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
)

type windowsRelayManagedLaunch struct {
	cancel context.CancelCauseFunc
	done   chan struct{}
	err    error
}

// The resident owner must keep this lease for the exact run until its outcome
// is reconciled. There is no installed start or broker activation here.
func startWindowsRelayManagedLaunch(ctx context.Context, plan windowsRelayVerifiedLaunchPlan) (*windowsRelayManagedLaunch, error) {
	if !plan.validInputs() || plan.parked != nil || ctx.Err() != nil {
		return nil, errWindowsRelayLaunchPlan
	}
	return superviseWindowsRelayManagedLaunch(ctx, func(ctx context.Context) error {
		return runWindowsRelayVerifiedLaunch(ctx, plan)
	}), nil
}

func superviseWindowsRelayManagedLaunch(ctx context.Context, run func(context.Context) error) *windowsRelayManagedLaunch {
	ctx, cancel := context.WithCancelCause(ctx)
	launch := &windowsRelayManagedLaunch{cancel: cancel, done: make(chan struct{})}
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
