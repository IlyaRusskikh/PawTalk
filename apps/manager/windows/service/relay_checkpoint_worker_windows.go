package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

var errWindowsRelayCheckpointWorker = errors.New("Windows Relay terminal checkpoint could not be confirmed")

type windowsRelayCheckpointScope struct {
	Binding      windowsRelayWorkerBinding `json:"binding"`
	StateBinding string                    `json:"stateBinding"`
	Secret       string                    `json:"secret"`
	windowsRelayCheckpointLimits
}

type windowsRelayCheckpointLimits struct {
	AttachmentLimit int64 `json:"attachmentLimit"`
	TotalLimit      int64 `json:"totalLimit"`
	BrokerLimit     int64 `json:"brokerLimit"`
}

func (limits windowsRelayCheckpointLimits) valid() bool {
	return limits.AttachmentLimit > 0 && limits.AttachmentLimit <= 4096 &&
		limits.BrokerLimit > 0 && limits.BrokerLimit <= limits.TotalLimit && limits.TotalLimit <= 64<<30
}

type windowsRelayCheckpointRequest struct {
	ctx   context.Context
	reply chan windowsRelayCheckpointResult
}

type windowsRelayCheckpointResult struct {
	operation string
	err       error
}

type windowsRelayTerminalCapture struct {
	launch       *windowsRelayCheckpointLaunch
	stateBinding string
	limits       windowsRelayCheckpointLimits
	requests     chan windowsRelayCheckpointRequest
	status       chan windowsRelayRuntimeStatusRequest
	command      func(context.Context, []string) *exec.Cmd
}

func runWindowsRelayCheckpointWorker(ctx context.Context, root string, checkpoint *windowsRelayTerminalCapture,
	process windows.Handle, binding windowsRelayWorkerBinding, secret [32]byte, stop func() error) (operation string, result error) {
	if checkpoint.launch.parent == nil || checkpoint.launch.peer != 0 || checkpoint.launch.stage == 0 || secret == ([32]byte{}) ||
		!windowsRelayLaunchHex(checkpoint.stateBinding, 64) || !checkpoint.limits.valid() || !windowsRelayProcessAlive(process) || ctx.Err() != nil {
		return "", errWindowsRelayCheckpointWorker
	}
	current := windows.CurrentProcess()
	var handles []syscall.Handle
	arguments := []string{"--capture-retire-room", root}
	for i, source := range []windows.Handle{windows.Handle(checkpoint.launch.parent.Fd()), checkpoint.launch.stage, process} {
		var inherited windows.Handle
		flags := uint32(windows.DUPLICATE_SAME_ACCESS)
		var access uint32
		if i == 2 {
			flags, access = 0, windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION
		}
		if err := windows.DuplicateHandle(current, source, current, &inherited, access, true, flags); err != nil {
			return "", errors.Join(errWindowsRelayCheckpointWorker, err)
		}
		defer windows.CloseHandle(inherited)
		handles = append(handles, syscall.Handle(inherited))
		arguments = append(arguments, strconv.FormatUint(uint64(inherited), 10))
	}
	defer checkpoint.launch.parent.Close()
	run := func(command *exec.Cmd) error {
		if command.SysProcAttr == nil {
			command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		}
		command.SysProcAttr.AdditionalInheritedHandles = handles
		operation, result = exchangeWindowsRelayCheckpointWorker(command, windowsRelayCheckpointScope{
			Binding: binding, StateBinding: checkpoint.stateBinding, Secret: hex.EncodeToString(secret[:]),
			windowsRelayCheckpointLimits: checkpoint.limits,
		}, stop)
		return result
	}
	if checkpoint.command != nil { // Native integration fixture, with the same exact inherited handles.
		result = run(checkpoint.command(ctx, arguments))
	} else {
		result = withShippedWindowsRelayWorker(base(), func(script string, env []string) error {
			command := python(ctx, script, arguments...)
			command.Dir, command.Env = base(), env
			return run(command)
		})
	}
	return operation, result
}

func exchangeWindowsRelayCheckpointWorker(command *exec.Cmd, scope windowsRelayCheckpointScope, stop func() error) (string, error) {
	input, err := command.StdinPipe()
	if err != nil {
		return "", err
	}
	defer input.Close()
	output, err := command.StdoutPipe()
	if err != nil {
		return "", err
	}
	defer output.Close()
	command.WaitDelay = time.Second
	if err := command.Start(); err != nil {
		return "", err
	}
	defer func() {
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	}()
	encoded, err := json.Marshal(scope)
	if err != nil {
		return "", err
	}
	err = writeWindowsRelayWorkerFrame(input, encoded)
	clear(encoded)
	if err != nil {
		return "", err
	}
	request, err := readWindowsRelayWorkerFrame(output)
	if err != nil {
		return "", errors.Join(errWindowsRelayCheckpointWorker, err)
	}
	operation, found := strings.CutPrefix(string(request), "stop:")
	if !found || !windowsRelayLaunchHex(operation, 32) || operation == strings.Repeat("0", 32) {
		return "", errWindowsRelayCheckpointWorker
	}
	if err := stop(); err != nil {
		return "", errors.Join(errWindowsRelayCheckpointWorker, err)
	}
	if err := writeWindowsRelayWorkerFrame(input, []byte("drained")); err != nil {
		return "", err
	}
	input.Close()
	ack, err := readWindowsRelayWorkerFrame(output)
	if err != nil || string(ack) != "retired:"+operation {
		return "", errors.Join(errWindowsRelayCheckpointWorker, err)
	}
	var trailing [1]byte
	if n, err := output.Read(trailing[:]); n != 0 || err != io.EOF {
		return "", errors.Join(errWindowsRelayCheckpointWorker, err)
	}
	if err := command.Wait(); err != nil {
		return "", errors.Join(errWindowsRelayCheckpointWorker, err)
	}
	return operation, nil
}
