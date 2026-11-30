package main

import (
	"context"
	"errors"
	"os/exec"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const windowsRelayOperationsInterval = time.Minute
const windowsRelayOperationsPersistLimit = 3 * time.Second

func (owner *windowsRelayResidentOwner) collectOperations(ctx context.Context, interval time.Duration,
	persist func(context.Context, []byte) error) {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			owner.collectOperationsOnce(ctx, persist)
			timer.Reset(interval) // Skip cycles spent in capture, contention or other work.
		}
	}
}

func (owner *windowsRelayResidentOwner) collectOperationsOnce(ctx context.Context, persist func(context.Context, []byte) error) {
	owner.mu.Lock()
	run := owner.run
	active := !owner.closing && run != nil && run.launch.life != nil && run.launch.life.Err() == nil &&
		run.launch.status != nil && run.state() == windowsRelayResidentOwned
	owner.mu.Unlock()
	if !active || ctx.Err() != nil {
		return
	}

	scope, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(run.launch.life, cancel)
	defer stop()
	observe, finishObservation := context.WithTimeout(scope, windowsRelayRuntimeStatusTimeout)
	sample := run.launch.readRuntimeObservation(observe, windowsRelayOperationsObservation, "", false)
	finishObservation()
	if len(sample) == 0 || scope.Err() != nil || run.launch.life.Err() != nil {
		return
	}

	owner.mu.Lock()
	current := !owner.closing && owner.run == run && run.state() == windowsRelayResidentOwned
	owner.mu.Unlock()
	if current {
		write, cancel := context.WithTimeout(scope, windowsRelayOperationsPersistLimit)
		defer cancel()
		// Best effort diagnostics. Failure is a gap and never alters Relay.
		_ = persist(write, sample)
	}
}

func persistWindowsRelayOperations(ctx context.Context, root string, sample []byte) error {
	return withShippedWindowsRelayWorker(base(), func(script string, env []string) error {
		return runWindowsRelayOperationsWorker(ctx, sample, func(parent, input string) *exec.Cmd {
			command := python(ctx, script, "--record-operations", root, parent, input)
			command.Dir, command.Env = base(), env
			return command
		})
	})
}

// Use an inherited private input pipe for the bounded authenticated sample.
// The worker and any filesystem helper it starts stay in a cancellable Job.
func runWindowsRelayOperationsWorker(ctx context.Context, sample []byte, build func(string, string) *exec.Cmd) error {
	if ctx.Err() != nil || len(sample) == 0 || len(sample) > windowsRelayRuntimeStatusLimit {
		return errWindowsRelayRecoveryOperator
	}
	parent, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, true, windows.GetCurrentProcessId())
	if err != nil {
		return err
	}
	defer windows.CloseHandle(parent)

	var input, writer windows.Handle
	attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	if err := windows.CreatePipe(&input, &writer, &attributes, windowsRelayRuntimeStatusLimit); err != nil {
		return err
	}
	defer windows.CloseHandle(input)
	if err := windows.SetHandleInformation(writer, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
		windows.CloseHandle(writer)
		return err
	}
	var count uint32
	err = windows.WriteFile(writer, sample, &count, nil)
	closeErr := windows.CloseHandle(writer)
	if err != nil || closeErr != nil || int(count) != len(sample) {
		return errors.Join(errWindowsRelayRecoveryOperator, err, closeErr)
	}

	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(job)
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return err
	}
	command := build(strconv.FormatUint(uint64(parent), 10), strconv.FormatUint(uint64(input), 10))
	command.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(parent), syscall.Handle(input)}}
	return runWindowsServerJobCommand(ctx, command, job)
}
