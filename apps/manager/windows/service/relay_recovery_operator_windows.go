package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const windowsRelayRecoveryOperatorAccess = 0x00120183

type windowsRelayRecoveryAction byte

const (
	windowsRelaySelectRoom windowsRelayRecoveryAction = iota + 1
	windowsRelayCaptureRoom
	windowsRelayPublishRoom
	windowsRelayObserveRuntime
	windowsRelayReadResetProposal
	windowsRelayObserveOperations
	windowsRelayObserveInventory
)

func (action windowsRelayRecoveryAction) readOnly() bool {
	return action == windowsRelayObserveRuntime || action == windowsRelayReadResetProposal ||
		action == windowsRelayObserveOperations || action == windowsRelayObserveInventory
}

var errWindowsRelayRecoveryOperator = errors.New("Windows Manager could not confirm the Relay recovery operation")
var errWindowsRelayCheckpointPair = errors.New("Windows Relay checkpoint retired, but recovery pair publication was not confirmed")

func windowsRelayRecoveryPipeName(root string) string {
	digest := windowsRelayResidentRootDigest(root)
	return `\\.\pipe\PawTalk.Relay.Recovery.v1.` + hex.EncodeToString(digest[:])
}

func (owner *windowsRelayResidentOwner) openRecoveryPipe(ctx context.Context, system *windows.SID) chan struct{} {
	descriptor, err := windows.SecurityDescriptorFromString("O:" + system.String() + "D:P(A;;0x00120183;;;SY)(A;;0x00120183;;;BA)")
	if err != nil {
		return nil
	}
	pipe, err := createWindowsRelayRecoveryPipe(windowsRelayRecoveryPipeName(owner.root), descriptor)
	if err != nil {
		return nil
	}
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, windows.GetCurrentProcessId())
	if err != nil {
		windows.CloseHandle(pipe)
		return nil
	}
	done := make(chan struct{})
	transport := &windowsRelayHostPipe{pipe: pipe, process: process}
	go func() {
		defer close(done)
		defer windows.CloseHandle(pipe)
		defer windows.CloseHandle(process)
		serveWindowsRelayLocalPipe(ctx, transport, func() {
			exchangeWindowsRelayRecoveryActions(ctx, transport, owner.root, func() bool {
				return windowsRelayPipeTokenAllowed(pipe, windowsRelayRecoveryOperatorToken)
			}, func(ctx context.Context, operation string) error {
				if err := owner.requireInstalledStartAvailable(ctx); err != nil {
					return err
				}
				return selectWindowsRelayRecoveredCommunity(ctx, owner.root, operation)
			}, owner.captureRecoveryPair, owner.publishRecoveryPair, owner.observeRuntime, owner.inspectResetProposal, owner.observeInventory)
		})
	}()
	return done
}

func (owner *windowsRelayResidentOwner) captureRecoveryPair(ctx context.Context) (string, error) {
	owner.mu.Lock()
	run := owner.run
	available := !owner.closing && run != nil && run.state() == windowsRelayResidentOwned && run.launch.terminal != nil
	owner.mu.Unlock()
	if !available || ctx.Err() != nil {
		return "", errWindowsRelayCheckpointWorker
	}
	operation, err := run.launch.captureAndStop(ctx)
	if err != nil {
		return operation, err
	}
	return operation, owner.publishRecoveryPair(ctx, operation)
}

func (owner *windowsRelayResidentOwner) publishRecoveryPair(ctx context.Context, operation string) error {
	if err := owner.requireInstalledStartAvailable(ctx); err != nil {
		return err
	}
	return publishWindowsRetiredRelayRoom(ctx, owner.root, operation)
}

func createWindowsRelayRecoveryPipe(name string, descriptor *windows.SECURITY_DESCRIPTOR) (windows.Handle, error) {
	security := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	return windows.CreateNamedPipe(wide(name), windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE|windows.FILE_FLAG_OVERLAPPED,
		windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_REJECT_REMOTE_CLIENTS,
		1, windowsRelayResidentFrame, windowsRelayResidentFrame, 1000, &security)
}

func windowsRelayRecoveryOperatorToken(token windows.Token) bool {
	user, err := token.GetTokenUser()
	if err != nil {
		return false
	}
	if user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return true
	}
	groups, err := token.GetTokenGroups()
	if err != nil || !token.IsElevated() {
		return false
	}
	for _, group := range groups.AllGroups() {
		if group.Sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) &&
			group.Attributes&(windows.SE_GROUP_ENABLED|windows.SE_GROUP_USE_FOR_DENY_ONLY) == windows.SE_GROUP_ENABLED {
			return true
		}
	}
	return false
}

func exchangeWindowsRelayRecoveryActions(ctx context.Context, transport *windowsRelayHostPipe, root string, authorize func() bool,
	selectRoom func(context.Context, string) error, capture func(context.Context) (string, error),
	publish func(context.Context, string) error, observe func(context.Context, windowsRelayObservation) []byte,
	resetProposal func(context.Context) []byte, inventory func(context.Context, string) []byte) {
	readContext, cancel := context.WithTimeout(ctx, windowsRelayCallLimit)
	var request [windowsRelayResidentFrame + windowsRelayInventoryCursorLimit + 1]byte
	count, err := transport.overlapped(readContext, func(io *windows.Overlapped, count *uint32) error {
		return windows.ReadFile(transport.pipe, request[:], count, io)
	})
	cancel()
	action := windowsRelayRecoveryAction(request[0])
	if err != nil || count < windowsRelayResidentFrame || count > windowsRelayResidentFrame+windowsRelayInventoryCursorLimit ||
		(action != windowsRelayObserveInventory && count != windowsRelayResidentFrame) ||
		action < windowsRelaySelectRoom || action > windowsRelayObserveInventory ||
		[windowsRelayResidentNonce]byte(request[1:windowsRelayResidentRoot]) == ([windowsRelayResidentNonce]byte{}) ||
		[32]byte(request[windowsRelayResidentRoot:windowsRelayResidentRunID]) != windowsRelayResidentRootDigest(root) || !authorize() || ctx.Err() != nil {
		return
	}
	end := request[windowsRelayResidentRunID:windowsRelayResidentFrame]
	if action.readOnly() {
		requestSize := int(count)
		timeout := windowsRelayRuntimeStatusTimeout
		if action == windowsRelayReadResetProposal {
			timeout = windowsRelayResetProposalTimeout
		}
		if [windowsRelayResidentID]byte(end) != ([windowsRelayResidentID]byte{}) {
			return
		}
		call, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		var payload []byte
		switch {
		case action == windowsRelayReadResetProposal && resetProposal != nil:
			payload = resetProposal(call)
		case action == windowsRelayObserveRuntime && observe != nil:
			payload = observe(call, windowsRelayStatusObservation)
		case action == windowsRelayObserveOperations && observe != nil:
			payload = observe(call, windowsRelayOperationsObservation)
		case action == windowsRelayObserveInventory && inventory != nil:
			cursor := string(request[windowsRelayResidentFrame:requestSize])
			if !validWindowsRelayInventoryCursor(cursor) {
				return
			}
			payload = inventory(call, cursor)
		}
		if len(payload) == 0 || len(payload) > windowsRelayRuntimeStatusLimit || call.Err() != nil {
			return
		}
		reply := append(request[:requestSize:requestSize], payload...)
		count, err := transport.overlapped(call, func(io *windows.Overlapped, count *uint32) error {
			return windows.WriteFile(transport.pipe, reply, count, io)
		})
		if err == nil && int(count) == len(reply) {
			_, _ = transport.overlapped(call, func(io *windows.Overlapped, count *uint32) error {
				return windows.ReadFile(transport.pipe, request[:1], count, io)
			})
		}
		return
	}
	request[0] = 0
	switch action {
	case windowsRelaySelectRoom:
		if err := selectRoom(ctx, hex.EncodeToString(end)); err == nil {
			request[0] = byte(action)
		}
	case windowsRelayCaptureRoom:
		if [windowsRelayResidentID]byte(end) != ([windowsRelayResidentID]byte{}) {
			break
		}
		operation, err := capture(ctx)
		if windowsRelayLaunchHex(operation, 32) && operation != strings.Repeat("0", 32) {
			_, _ = hex.Decode(end, []byte(operation))
			request[0] = 2
			if err == nil {
				request[0] = 1
			}
		}
	case windowsRelayPublishRoom:
		if [windowsRelayResidentID]byte(end) != ([windowsRelayResidentID]byte{}) && publish(ctx, hex.EncodeToString(end)) == nil {
			request[0] = byte(action)
		}
	}
	writeContext, cancel := context.WithTimeout(ctx, windowsRelayCallLimit)
	defer cancel()
	count, err = transport.overlapped(writeContext, func(io *windows.Overlapped, count *uint32) error {
		return windows.WriteFile(transport.pipe, request[:windowsRelayResidentFrame], count, io)
	})
	if err == nil && count == windowsRelayResidentFrame {
		// DisconnectNamedPipe discards an unread reply.
		_, _ = transport.overlapped(writeContext, func(io *windows.Overlapped, count *uint32) error {
			return windows.ReadFile(transport.pipe, request[:1], count, io)
		})
	}
}

func requestWindowsRelayRecovery(root, operation string) error {
	if !windowsRelayLaunchHex(operation, 32) {
		return errWindowsRelayRecoveryOperator
	}
	_, err := requestWindowsRelayRecoveryAction(root, windowsRelaySelectRoom, operation)
	return err
}

func requestWindowsRelayRecoveryAction(root string, action windowsRelayRecoveryAction, operation string) (string, error) {
	root, local := windowsRelayLocalLaunchPath(root)
	if !local || !windowsRelayRecoveryOperatorToken(windows.GetCurrentProcessToken()) ||
		!windowsRelayExistingParkRoot(root) {
		return "", errWindowsRelayRecoveryOperator
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return "", errors.Join(errWindowsRelayRecoveryOperator, err)
	}
	defer windows.CloseServiceHandle(scm)
	name := serviceName("manager", root)
	serviceHandle, err := windows.OpenService(scm, wide(name), windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return "", errors.Join(errWindowsRelayRecoveryOperator, err)
	}
	service := &mgr.Service{Name: name, Handle: serviceHandle}
	defer service.Close()
	status, err := service.Query()
	if err != nil || status.State != svc.Running || status.ProcessId == 0 {
		return "", errors.Join(errWindowsRelayRecoveryOperator, err)
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, status.ProcessId)
	if err != nil {
		return "", errors.Join(errWindowsRelayRecoveryOperator, err)
	}
	defer windows.CloseHandle(process)
	if !windowsRelayMatchesImage(process, executable()) || !windowsRelayProcessAlive(process) {
		return "", errWindowsRelayRecoveryOperator
	}
	timeout := 350 * time.Second
	if action == windowsRelayReadResetProposal {
		timeout = windowsRelayResetProposalTimeout + time.Second
	} else if action.readOnly() {
		timeout = windowsRelayRuntimeStatusTimeout + time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return callWindowsRelayRecoveryAction(ctx, windowsRelayRecoveryPipeName(root), process, root, action, operation, func(pipe windows.Handle) bool {
		return windowsRelayRecoveryPipeSecurity(pipe, status.ProcessId)
	})
}

func windowsRelayRecoveryPipeSecurity(pipe windows.Handle, pid uint32) bool {
	var actualPID uint32
	if windows.GetNamedPipeServerProcessId(pipe, &actualPID) != nil || actualPID != pid {
		return false
	}
	descriptor, err := windows.GetSecurityInfo(pipe, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil || !owner.IsWellKnown(windows.WinLocalSystemSid) {
		return false
	}
	acl := windowsRelayParkDACL(descriptor, 2)
	if acl == nil {
		return false
	}
	var system, admin bool
	for i := uint32(0); i < 2; i++ {
		ace, sid := readWindowsRelayParkACE(acl, i, 0)
		if ace == nil || ace.Mask != windowsRelayRecoveryOperatorAccess {
			return false
		}
		system = system || sid.IsWellKnown(windows.WinLocalSystemSid)
		admin = admin || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
	}
	return system && admin
}

func callWindowsRelayRecoveryAction(ctx context.Context, name string, process windows.Handle, root string,
	action windowsRelayRecoveryAction, operation string,
	qualify func(windows.Handle) bool) (string, error) {
	open, cancel := context.WithTimeout(ctx, windowsRelayCallLimit)
	pipe, err := openWindowsRelayRecoveryClient(open, name, process)
	cancel()
	if err != nil {
		return "", errors.Join(errWindowsRelayRecoveryOperator, err)
	}
	defer windows.CloseHandle(pipe)
	mode := uint32(windows.PIPE_READMODE_MESSAGE)
	if !qualify(pipe) || windows.SetNamedPipeHandleState(pipe, &mode, nil, nil) != nil {
		return "", errWindowsRelayRecoveryOperator
	}
	var buffer [windowsRelayResidentFrame + windowsRelayInventoryCursorLimit]byte
	request := buffer[:windowsRelayResidentFrame]
	request[0] = byte(action)
	if _, err := rand.Read(request[1:windowsRelayResidentRoot]); err != nil {
		return "", err
	}
	digest := windowsRelayResidentRootDigest(root)
	copy(request[windowsRelayResidentRoot:windowsRelayResidentRunID], digest[:])
	switch action {
	case windowsRelayCaptureRoom, windowsRelayObserveRuntime, windowsRelayReadResetProposal, windowsRelayObserveOperations:
		if operation != "" {
			return "", errWindowsRelayRecoveryOperator
		}
	case windowsRelayObserveInventory:
		if !validWindowsRelayInventoryCursor(operation) {
			return "", errWindowsRelayRecoveryOperator
		}
		request = append(request, operation...)
	case windowsRelaySelectRoom, windowsRelayPublishRoom:
		if !windowsRelayLaunchHex(operation, 32) || (action == windowsRelayPublishRoom && operation == strings.Repeat("0", 32)) {
			return "", errWindowsRelayRecoveryOperator
		}
		if _, err := hex.Decode(request[windowsRelayResidentRunID:], []byte(operation)); err != nil {
			return "", err
		}
	default:
		return "", errWindowsRelayRecoveryOperator
	}
	transport := &windowsRelayHostPipe{pipe: pipe, process: process}
	count, err := transport.overlapped(ctx, func(io *windows.Overlapped, count *uint32) error {
		return windows.WriteFile(pipe, request[:], count, io)
	})
	if err != nil || int(count) != len(request) {
		return "", errors.Join(errWindowsRelayRecoveryOperator, err)
	}
	if action.readOnly() {
		var observed [windowsRelayResidentFrame + windowsRelayInventoryCursorLimit + windowsRelayRuntimeStatusLimit + 1]byte
		count, err := transport.overlapped(ctx, func(io *windows.Overlapped, count *uint32) error {
			return windows.ReadFile(pipe, observed[:], count, io)
		})
		if err != nil || int(count) <= len(request) || int(count) > len(request)+windowsRelayRuntimeStatusLimit ||
			!bytes.Equal(observed[:len(request)], request) || !qualify(pipe) || !windowsRelayProcessAlive(process) || ctx.Err() != nil {
			return "", errors.Join(errWindowsRelayRecoveryOperator, err)
		}
		return string(observed[len(request):count]), nil
	}
	var reply [windowsRelayResidentFrame + 1]byte
	count, err = transport.overlapped(ctx, func(io *windows.Overlapped, count *uint32) error {
		return windows.ReadFile(pipe, reply[:], count, io)
	})
	if err != nil || count != windowsRelayResidentFrame {
		return "", errors.Join(errWindowsRelayRecoveryOperator, err)
	}
	if action != windowsRelayCaptureRoom {
		if !bytes.Equal(reply[:windowsRelayResidentFrame], request) {
			return "", errWindowsRelayRecoveryOperator
		}
		return operation, nil
	}
	if !bytes.Equal(reply[1:windowsRelayResidentRunID], request[1:windowsRelayResidentRunID]) ||
		[windowsRelayResidentID]byte(reply[windowsRelayResidentRunID:windowsRelayResidentFrame]) == ([windowsRelayResidentID]byte{}) {
		return "", errWindowsRelayRecoveryOperator
	}
	checkpoint := hex.EncodeToString(reply[windowsRelayResidentRunID:windowsRelayResidentFrame])
	switch reply[0] {
	case 1:
		return checkpoint, nil
	case 2:
		return checkpoint, errWindowsRelayCheckpointPair
	default:
		return "", errWindowsRelayRecoveryOperator
	}
}

func openWindowsRelayRecoveryClient(ctx context.Context, name string, process windows.Handle) (windows.Handle, error) {
	retry := time.NewTicker(25 * time.Millisecond)
	defer retry.Stop()
	for ctx.Err() == nil && windowsRelayProcessAlive(process) {
		pipe, err := windows.CreateFile(wide(name), windowsRelayRecoveryOperatorAccess, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return pipe, err
		}
		// The old connection can still be disconnecting. Retry opening only,
		// before a new operation has been submitted.
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-retry.C:
		}
	}
	return 0, errors.Join(errWindowsRelayRecoveryOperator, ctx.Err())
}
