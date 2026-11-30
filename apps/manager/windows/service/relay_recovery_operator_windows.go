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

var errWindowsRelayRecoveryOperator = errors.New("Windows Manager could not confirm Relay recovery selection")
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
			}, owner.captureRecoveryPair)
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
	return operation, publishWindowsRetiredRelayRoom(ctx, owner.root, operation)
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
	selectRoom func(context.Context, string) error, capture func(context.Context) (string, error)) {
	readContext, cancel := context.WithTimeout(ctx, windowsRelayCallLimit)
	var request [windowsRelayResidentFrame + 1]byte
	count, err := transport.overlapped(readContext, func(io *windows.Overlapped, count *uint32) error {
		return windows.ReadFile(transport.pipe, request[:], count, io)
	})
	cancel()
	if err != nil || count != windowsRelayResidentFrame || (request[0] != 1 && request[0] != 2) ||
		[windowsRelayResidentNonce]byte(request[1:windowsRelayResidentRoot]) == ([windowsRelayResidentNonce]byte{}) ||
		[32]byte(request[windowsRelayResidentRoot:windowsRelayResidentRunID]) != windowsRelayResidentRootDigest(root) || !authorize() || ctx.Err() != nil {
		return
	}
	action := request[0]
	end := request[windowsRelayResidentRunID:windowsRelayResidentFrame]
	request[0] = 0
	if action == 1 {
		if err := selectRoom(ctx, hex.EncodeToString(end)); err == nil {
			request[0] = 1
		}
	} else if capture != nil && [windowsRelayResidentID]byte(end) == ([windowsRelayResidentID]byte{}) {
		operation, err := capture(ctx)
		if windowsRelayLaunchHex(operation, 32) && operation != strings.Repeat("0", 32) {
			_, _ = hex.Decode(end, []byte(operation))
			request[0] = 2
			if err == nil {
				request[0] = 1
			}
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
	_, err := requestWindowsRelayRecoveryAction(root, operation)
	return err
}

func requestWindowsRelayRecoveryAction(root, operation string) (string, error) {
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
	ctx, cancel := context.WithTimeout(context.Background(), 350*time.Second)
	defer cancel()
	return callWindowsRelayRecoveryAction(ctx, windowsRelayRecoveryPipeName(root), process, root, operation, func(pipe windows.Handle) bool {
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

func callWindowsRelayRecoveryAction(ctx context.Context, name string, process windows.Handle, root, operation string,
	qualify func(windows.Handle) bool) (string, error) {
	pipe, err := windows.CreateFile(wide(name), windowsRelayRecoveryOperatorAccess, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		return "", errors.Join(errWindowsRelayRecoveryOperator, err)
	}
	defer windows.CloseHandle(pipe)
	mode := uint32(windows.PIPE_READMODE_MESSAGE)
	if !qualify(pipe) || windows.SetNamedPipeHandleState(pipe, &mode, nil, nil) != nil {
		return "", errWindowsRelayRecoveryOperator
	}
	var request [windowsRelayResidentFrame]byte
	request[0] = 1
	if _, err := rand.Read(request[1:windowsRelayResidentRoot]); err != nil {
		return "", err
	}
	digest := windowsRelayResidentRootDigest(root)
	copy(request[windowsRelayResidentRoot:windowsRelayResidentRunID], digest[:])
	if operation == "" {
		request[0] = 2
	} else {
		if !windowsRelayLaunchHex(operation, 32) {
			return "", errWindowsRelayRecoveryOperator
		}
		if _, err := hex.Decode(request[windowsRelayResidentRunID:], []byte(operation)); err != nil {
			return "", err
		}
	}
	transport := &windowsRelayHostPipe{pipe: pipe, process: process}
	count, err := transport.overlapped(ctx, func(io *windows.Overlapped, count *uint32) error {
		return windows.WriteFile(pipe, request[:], count, io)
	})
	if err != nil || count != windowsRelayResidentFrame {
		return "", errors.Join(errWindowsRelayRecoveryOperator, err)
	}
	var reply [windowsRelayResidentFrame + 1]byte
	count, err = transport.overlapped(ctx, func(io *windows.Overlapped, count *uint32) error {
		return windows.ReadFile(pipe, reply[:], count, io)
	})
	if err != nil || count != windowsRelayResidentFrame {
		return "", errors.Join(errWindowsRelayRecoveryOperator, err)
	}
	if operation != "" {
		if [windowsRelayResidentFrame]byte(reply[:windowsRelayResidentFrame]) != request {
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
