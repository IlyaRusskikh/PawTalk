package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const windowsRelayRecoveryOperatorAccess = 0x00120183
const windowsRelayCapacityOperatorTimeout = 45 * time.Second
const windowsRelayProtectedResetOperatorTimeout = 180 * time.Second
const windowsRelayDisclosureBundleTimeout = 10 * time.Second

type windowsRelayRecoveryAction byte

const (
	windowsRelaySelectRoom windowsRelayRecoveryAction = iota + 1
	windowsRelayCaptureRoom
	windowsRelayPublishRoom
	windowsRelayObserveRuntime
	windowsRelayReadResetProposal
	windowsRelayObserveOperations
	windowsRelayObserveInventory
	windowsRelayControlIntake
	windowsRelayAssignOperator
	windowsRelayPrepareCapacity
	windowsRelayObserveCapacityCutover
	windowsRelayContinueCapacity
	windowsRelaySelectCapacityPlan
	windowsRelayCommitFirstCapacityPolicy
	windowsRelayBeginFirstCapacityOpen
	windowsRelayCommitSuccessorCapacityPolicy
	windowsRelayBeginSuccessorCapacityOpen
	windowsRelayConfirmProtectedReset
	windowsRelayReadProtectedResetProgress
	windowsRelayArmCommunityDisclosure
	windowsRelayReadCommunityDisclosureBundle
	windowsRelayMigratePreaccept
	windowsRelayMigrateDecision
	windowsRelayMigrateSuccessorPrekey
)

func (action windowsRelayRecoveryAction) readOnly() bool {
	return action == windowsRelayObserveRuntime || action == windowsRelayReadResetProposal ||
		action == windowsRelayReadProtectedResetProgress ||
		action == windowsRelayObserveOperations || action == windowsRelayObserveInventory ||
		action == windowsRelayObserveCapacityCutover || action == windowsRelayReadCommunityDisclosureBundle
}

func (action windowsRelayRecoveryAction) returnsPayload() bool {
	return action.readOnly() || action == windowsRelayControlIntake || action == windowsRelayAssignOperator ||
		action == windowsRelayPrepareCapacity || action == windowsRelayContinueCapacity ||
		action == windowsRelaySelectCapacityPlan || action == windowsRelayCommitFirstCapacityPolicy ||
		action == windowsRelayBeginFirstCapacityOpen || action == windowsRelayCommitSuccessorCapacityPolicy ||
		action == windowsRelayBeginSuccessorCapacityOpen || action == windowsRelayConfirmProtectedReset ||
		action == windowsRelayArmCommunityDisclosure || action == windowsRelayMigratePreaccept ||
		action == windowsRelayMigrateDecision || action == windowsRelayMigrateSuccessorPrekey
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
			}, owner.captureRecoveryPair, owner.publishRecoveryPair, owner.observeRuntime, owner.inspectResetProposal, owner.observeInventory,
				func(ctx context.Context, command string) []byte {
					return owner.observeRuntimePage(ctx, windowsRelayIntakeObservation, command)
				}, func(ctx context.Context, command string) []byte {
					return owner.observeRuntimePage(ctx, windowsRelayOperatorObservation, command)
				}, func(ctx context.Context, command string) []byte {
					owner.capacityPrepareStage.Store(0)
					result, err := owner.prepareCapacityNative(ctx, command, func() bool {
						return windowsRelayPipeTokenAllowed(pipe, windowsRelayRecoveryOperatorToken)
					})
					if err != nil {
						owner.capacityPrepareFailed.Store(owner.capacityPrepareStage.Load())
					} else {
						owner.capacityPrepareFailed.Store(0)
					}
					return result
				}, func(ctx context.Context, _ string) []byte { return owner.capacityCutoverObservation(ctx) },
				func(ctx context.Context, command string) []byte {
					owner.capacityContinueStage.Store(0)
					result, err := owner.continueCapacityNative(ctx, command, func() bool {
						return windowsRelayPipeTokenAllowed(pipe, windowsRelayRecoveryOperatorToken)
					})
					if err != nil {
						owner.capacityContinueFailed.Store(owner.capacityContinueStage.Load())
					} else {
						owner.capacityContinueFailed.Store(0)
					}
					return result
				}, func(ctx context.Context, command string) []byte {
					owner.capacitySelectStage.Store(1)
					result, err := owner.selectCapacityPlan(ctx, command, func() bool {
						return windowsRelayPipeTokenAllowed(pipe, windowsRelayRecoveryOperatorToken)
					})
					if err != nil {
						owner.capacitySelectFailed.Store(owner.capacitySelectStage.Load())
					} else {
						owner.capacitySelectFailed.Store(0)
					}
					return result
				}, func(ctx context.Context, command string) []byte {
					owner.capacityFirstPolicyStage.Store(1)
					result, err := owner.commitFirstCapacityPolicyNative(ctx, command, func() bool {
						return windowsRelayPipeTokenAllowed(pipe, windowsRelayRecoveryOperatorToken)
					})
					if err != nil {
						owner.capacityFirstPolicyFailed.Store(owner.capacityFirstPolicyStage.Load())
					} else {
						owner.capacityFirstPolicyFailed.Store(0)
					}
					return result
				}, func(ctx context.Context, command string) []byte {
					result, _ := owner.beginFirstCapacityOpenNative(ctx, command, func() bool {
						return windowsRelayPipeTokenAllowed(pipe, windowsRelayRecoveryOperatorToken)
					})
					return result
				}, func(ctx context.Context, command string) []byte {
					owner.capacitySuccessorPolicyStage.Store(1)
					result, err := owner.commitSuccessorCapacityPolicyNative(ctx, command, func() bool {
						return windowsRelayPipeTokenAllowed(pipe, windowsRelayRecoveryOperatorToken)
					})
					if err != nil {
						owner.capacitySuccessorPolicyFailed.Store(owner.capacitySuccessorPolicyStage.Load())
					} else {
						owner.capacitySuccessorPolicyFailed.Store(0)
					}
					return result
				}, func(ctx context.Context, command string) []byte {
					result, err := owner.beginSuccessorCapacityOpenNative(ctx, command, func() bool {
						return windowsRelayPipeTokenAllowed(pipe, windowsRelayRecoveryOperatorToken)
					})
					if err != nil {
						owner.capacitySuccessorOpenFailed.Store(owner.capacitySuccessorOpenStage.Load())
					} else {
						owner.capacitySuccessorOpenFailed.Store(0)
					}
					return result
				}, func(ctx context.Context, command string) []byte {
					return owner.handleProtectedResetCommand(ctx, command, func() bool {
						return windowsRelayPipeTokenAllowed(pipe, windowsRelayRecoveryOperatorToken)
					})
				}, func(ctx context.Context, _ string) []byte {
					return owner.inspectProtectedResetProgress(ctx)
				}, func(ctx context.Context, command string) []byte {
					result, _ := owner.armCommunityDisclosure(ctx, command, func() bool {
						return windowsRelayPipeTokenAllowed(pipe, windowsRelayRecoveryOperatorToken)
					})
					return result
				}, func(ctx context.Context, _ string) []byte {
					result, _ := owner.communityDisclosureBundle(ctx)
					return result
				}, func(ctx context.Context, _ string) []byte {
					return owner.migrateStoppedRelayProtocolResult(ctx, windowsRelayPreacceptMigration,
						func() bool { return windowsRelayPipeTokenAllowed(pipe, windowsRelayRecoveryOperatorToken) })
				}, func(ctx context.Context, _ string) []byte {
					return owner.migrateStoppedRelayProtocolResult(ctx, windowsRelayDecisionMigration,
						func() bool { return windowsRelayPipeTokenAllowed(pipe, windowsRelayRecoveryOperatorToken) })
				}, func(ctx context.Context, _ string) []byte {
					return owner.migrateStoppedRelayProtocolResult(ctx, windowsRelaySuccessorPrekeyMigration,
						func() bool { return windowsRelayPipeTokenAllowed(pipe, windowsRelayRecoveryOperatorToken) })
				})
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
	resetProposal func(context.Context) []byte, inventory func(context.Context, string) []byte, controls ...func(context.Context, string) []byte) {
	readContext, cancel := context.WithTimeout(ctx, windowsRelayCallLimit)
	var request [windowsRelayResidentFrame + windowsRelayCapacitySelectCommandLimit + 1]byte
	count, err := transport.read(readContext, request[:])
	cancel()
	action := windowsRelayRecoveryAction(request[0])
	if err != nil || count < windowsRelayResidentFrame || int(count) > len(request)-1 ||
		(action != windowsRelayObserveInventory && action != windowsRelayControlIntake && action != windowsRelayAssignOperator &&
			action != windowsRelayPrepareCapacity && action != windowsRelayContinueCapacity &&
			action != windowsRelaySelectCapacityPlan && action != windowsRelayCommitFirstCapacityPolicy &&
			action != windowsRelayBeginFirstCapacityOpen && action != windowsRelayCommitSuccessorCapacityPolicy &&
			action != windowsRelayBeginSuccessorCapacityOpen && action != windowsRelayConfirmProtectedReset &&
			action != windowsRelayArmCommunityDisclosure && count != windowsRelayResidentFrame) ||
		(action != windowsRelaySelectCapacityPlan && count > windowsRelayResidentFrame+windowsRelayOperatorCommandLimit) ||
		action < windowsRelaySelectRoom || action > windowsRelayMigrateSuccessorPrekey ||
		[windowsRelayResidentNonce]byte(request[1:windowsRelayResidentRoot]) == ([windowsRelayResidentNonce]byte{}) ||
		[32]byte(request[windowsRelayResidentRoot:windowsRelayResidentRunID]) != windowsRelayResidentRootDigest(root) || !authorize() || ctx.Err() != nil {
		return
	}
	end := request[windowsRelayResidentRunID:windowsRelayResidentFrame]
	if action.returnsPayload() {
		requestSize := int(count)
		timeout := windowsRelayRuntimeStatusTimeout
		if action == windowsRelayReadResetProposal {
			timeout = windowsRelayResetProposalTimeout
		} else if action == windowsRelayReadCommunityDisclosureBundle {
			timeout = windowsRelayDisclosureBundleTimeout
		} else if action == windowsRelayConfirmProtectedReset {
			timeout = windowsRelayProtectedResetOperatorTimeout
		} else if action == windowsRelayMigratePreaccept || action == windowsRelayMigrateDecision || action == windowsRelayMigrateSuccessorPrekey {
			timeout = 220 * time.Second
		} else if action == windowsRelayAssignOperator {
			command, valid := parseWindowsRelayOperatorCommand(string(request[windowsRelayResidentFrame:requestSize]))
			if !valid {
				return
			}
			if command.Action != "show" {
				timeout = 10 * time.Second
			}
		} else if action == windowsRelayPrepareCapacity || action == windowsRelayContinueCapacity ||
			action == windowsRelaySelectCapacityPlan || action == windowsRelayCommitFirstCapacityPolicy ||
			action == windowsRelayBeginFirstCapacityOpen || action == windowsRelayCommitSuccessorCapacityPolicy ||
			action == windowsRelayBeginSuccessorCapacityOpen || action == windowsRelayArmCommunityDisclosure {
			timeout = windowsRelayCapacityOperatorTimeout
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
		case action == windowsRelayControlIntake && len(controls) >= 1 && controls[0] != nil:
			command := string(request[windowsRelayResidentFrame:requestSize])
			if _, ok := parseWindowsRelayIntakeCommand(command); !ok {
				return
			}
			payload = controls[0](call, command)
		case action == windowsRelayAssignOperator && len(controls) >= 2 && controls[1] != nil:
			command := string(request[windowsRelayResidentFrame:requestSize])
			if _, ok := parseWindowsRelayOperatorCommand(command); !ok {
				return
			}
			payload = controls[1](call, command)
		case action == windowsRelayPrepareCapacity && len(controls) >= 3 && controls[2] != nil:
			command := string(request[windowsRelayResidentFrame:requestSize])
			if _, ok := parseWindowsRelayCapacityOperatorCommand(command); !ok {
				return
			}
			payload = controls[2](call, command)
		case action == windowsRelayObserveCapacityCutover && len(controls) >= 4 && controls[3] != nil:
			payload = controls[3](call, "")
		case action == windowsRelayContinueCapacity && len(controls) >= 5 && controls[4] != nil:
			command := string(request[windowsRelayResidentFrame:requestSize])
			if _, ok := parseWindowsRelayCapacityContinueCommand(command); !ok {
				return
			}
			payload = controls[4](call, command)
		case action == windowsRelaySelectCapacityPlan && len(controls) >= 6 && controls[5] != nil:
			command := string(request[windowsRelayResidentFrame:requestSize])
			if _, ok := parseWindowsRelayCapacitySelectCommand(command); !ok {
				return
			}
			payload = controls[5](call, command)
		case action == windowsRelayCommitFirstCapacityPolicy && len(controls) >= 7 && controls[6] != nil:
			command := string(request[windowsRelayResidentFrame:requestSize])
			if _, ok := parseWindowsRelayCapacityFirstPolicyCommand(command); !ok {
				return
			}
			payload = controls[6](call, command)
		case action == windowsRelayBeginFirstCapacityOpen && len(controls) >= 8 && controls[7] != nil:
			command := string(request[windowsRelayResidentFrame:requestSize])
			if _, ok := parseWindowsRelayCapacityFirstOpenCommand(command); !ok {
				return
			}
			payload = controls[7](call, command)
		case action == windowsRelayCommitSuccessorCapacityPolicy && len(controls) >= 9 && controls[8] != nil:
			command := string(request[windowsRelayResidentFrame:requestSize])
			if _, ok := parseWindowsRelayCapacitySuccessorCommand(command, "commit-successor-policy-native"); !ok {
				return
			}
			payload = controls[8](call, command)
		case action == windowsRelayBeginSuccessorCapacityOpen && len(controls) >= 10 && controls[9] != nil:
			command := string(request[windowsRelayResidentFrame:requestSize])
			if _, ok := parseWindowsRelayCapacitySuccessorCommand(command, "begin-successor-open-native"); !ok {
				return
			}
			payload = controls[9](call, command)
		case action == windowsRelayConfirmProtectedReset && len(controls) >= 11 && controls[10] != nil:
			command := string(request[windowsRelayResidentFrame:requestSize])
			if _, ok := parseWindowsRelayProtectedResetCommand(command); !ok {
				return
			}
			payload = controls[10](call, command)
		case action == windowsRelayReadProtectedResetProgress && len(controls) >= 12 && controls[11] != nil:
			payload = controls[11](call, "")
		case action == windowsRelayArmCommunityDisclosure && len(controls) >= 13 && controls[12] != nil:
			command := string(request[windowsRelayResidentFrame:requestSize])
			if _, ok := parseWindowsCommunityDisclosureArmCommand(command); !ok {
				return
			}
			payload = controls[12](call, command)
		case action == windowsRelayReadCommunityDisclosureBundle && len(controls) >= 14 && controls[13] != nil:
			payload = controls[13](call, "")
		case action == windowsRelayMigratePreaccept && len(controls) >= 15 && controls[14] != nil:
			payload = controls[14](call, "")
		case action == windowsRelayMigrateDecision && len(controls) >= 16 && controls[15] != nil:
			payload = controls[15](call, "")
		case action == windowsRelayMigrateSuccessorPrekey && len(controls) >= 17 && controls[16] != nil:
			payload = controls[16](call, "")
		}
		if len(payload) == 0 || len(payload) > windowsRelayRuntimeStatusLimit || call.Err() != nil {
			return
		}
		reply := append(request[:requestSize:requestSize], payload...)
		count, err := transport.write(call, reply)
		if err == nil && int(count) == len(reply) {
			_, _ = transport.read(call, request[:1])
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
	count, err = transport.write(writeContext, request[:windowsRelayResidentFrame])
	if err == nil && count == windowsRelayResidentFrame {
		// DisconnectNamedPipe discards an unread reply.
		_, _ = transport.read(writeContext, request[:1])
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
	if !windowsRelayRecoveryOperatorToken(windows.GetCurrentProcessToken()) {
		return "", errWindowsRelayRecoveryOperator
	}
	if !local || !windowsRelayExistingParkRoot(root) {
		return "", fmt.Errorf("%w: protected Manager root unavailable", errWindowsRelayRecoveryOperator)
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
	if err != nil {
		return "", errors.Join(errWindowsRelayRecoveryOperator, err)
	}
	if status.State != svc.Running || status.ProcessId == 0 {
		return "", fmt.Errorf("%w: Manager service is not running", errWindowsRelayRecoveryOperator)
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, status.ProcessId)
	if err != nil {
		return "", errors.Join(errWindowsRelayRecoveryOperator, err)
	}
	defer windows.CloseHandle(process)
	if !windowsRelayMatchesImage(process, executable()) || !windowsRelayProcessAlive(process) {
		return "", fmt.Errorf("%w: Manager service image unavailable", errWindowsRelayRecoveryOperator)
	}
	timeout := 350 * time.Second
	if action == windowsRelayReadResetProposal {
		timeout = windowsRelayResetProposalTimeout + time.Second
	} else if action == windowsRelayReadCommunityDisclosureBundle {
		timeout = windowsRelayDisclosureBundleTimeout + time.Second
	} else if action == windowsRelayConfirmProtectedReset {
		timeout = windowsRelayProtectedResetOperatorTimeout + time.Second
	} else if action == windowsRelayMigratePreaccept || action == windowsRelayMigrateDecision || action == windowsRelayMigrateSuccessorPrekey {
		timeout = 221 * time.Second
	} else if action.returnsPayload() {
		timeout = windowsRelayRuntimeStatusTimeout + time.Second
		if action == windowsRelayAssignOperator {
			command, valid := parseWindowsRelayOperatorCommand(operation)
			if !valid {
				return "", errWindowsRelayRecoveryOperator
			}
			if command.Action != "show" {
				timeout = 11 * time.Second
			}
		}
		if action == windowsRelayPrepareCapacity || action == windowsRelayContinueCapacity ||
			action == windowsRelaySelectCapacityPlan || action == windowsRelayCommitFirstCapacityPolicy ||
			action == windowsRelayBeginFirstCapacityOpen || action == windowsRelayCommitSuccessorCapacityPolicy ||
			action == windowsRelayBeginSuccessorCapacityOpen || action == windowsRelayArmCommunityDisclosure {
			timeout = windowsRelayCapacityOperatorTimeout + time.Second
		}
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
		return "", fmt.Errorf("%w: recovery pipe security or mode unavailable", errWindowsRelayRecoveryOperator)
	}
	var buffer [windowsRelayResidentFrame + windowsRelayCapacitySelectCommandLimit]byte
	request := buffer[:windowsRelayResidentFrame]
	request[0] = byte(action)
	if _, err := rand.Read(request[1:windowsRelayResidentRoot]); err != nil {
		return "", err
	}
	digest := windowsRelayResidentRootDigest(root)
	copy(request[windowsRelayResidentRoot:windowsRelayResidentRunID], digest[:])
	switch action {
	case windowsRelayCaptureRoom, windowsRelayObserveRuntime, windowsRelayReadResetProposal,
		windowsRelayReadProtectedResetProgress,
		windowsRelayObserveOperations, windowsRelayObserveCapacityCutover,
		windowsRelayReadCommunityDisclosureBundle,
		windowsRelayMigratePreaccept, windowsRelayMigrateDecision:
		if operation != "" {
			return "", errWindowsRelayRecoveryOperator
		}
	case windowsRelayObserveInventory:
		if !validWindowsRelayInventoryCursor(operation) {
			return "", errWindowsRelayRecoveryOperator
		}
		request = append(request, operation...)
	case windowsRelayControlIntake:
		if _, ok := parseWindowsRelayIntakeCommand(operation); !ok {
			return "", errWindowsRelayRecoveryOperator
		}
		request = append(request, operation...)
	case windowsRelayAssignOperator:
		if _, ok := parseWindowsRelayOperatorCommand(operation); !ok {
			return "", errWindowsRelayRecoveryOperator
		}
		request = append(request, operation...)
	case windowsRelayPrepareCapacity:
		if _, ok := parseWindowsRelayCapacityOperatorCommand(operation); !ok {
			return "", errWindowsRelayRecoveryOperator
		}
		request = append(request, operation...)
	case windowsRelayArmCommunityDisclosure:
		if _, ok := parseWindowsCommunityDisclosureArmCommand(operation); !ok {
			return "", errWindowsRelayRecoveryOperator
		}
		request = append(request, operation...)
	case windowsRelayContinueCapacity:
		if _, ok := parseWindowsRelayCapacityContinueCommand(operation); !ok {
			return "", errWindowsRelayRecoveryOperator
		}
		request = append(request, operation...)
	case windowsRelaySelectCapacityPlan:
		if _, ok := parseWindowsRelayCapacitySelectCommand(operation); !ok {
			return "", errWindowsRelayRecoveryOperator
		}
		request = append(request, operation...)
	case windowsRelayCommitFirstCapacityPolicy:
		if _, ok := parseWindowsRelayCapacityFirstPolicyCommand(operation); !ok {
			return "", errWindowsRelayRecoveryOperator
		}
		request = append(request, operation...)
	case windowsRelayBeginFirstCapacityOpen:
		if _, ok := parseWindowsRelayCapacityFirstOpenCommand(operation); !ok {
			return "", errWindowsRelayRecoveryOperator
		}
		request = append(request, operation...)
	case windowsRelayCommitSuccessorCapacityPolicy:
		if _, ok := parseWindowsRelayCapacitySuccessorCommand(operation, "commit-successor-policy-native"); !ok {
			return "", errWindowsRelayRecoveryOperator
		}
		request = append(request, operation...)
	case windowsRelayBeginSuccessorCapacityOpen:
		if _, ok := parseWindowsRelayCapacitySuccessorCommand(operation, "begin-successor-open-native"); !ok {
			return "", errWindowsRelayRecoveryOperator
		}
		request = append(request, operation...)
	case windowsRelayConfirmProtectedReset:
		if _, ok := parseWindowsRelayProtectedResetCommand(operation); !ok {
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
	count, err := transport.write(ctx, request[:])
	if err != nil || int(count) != len(request) {
		return "", errors.Join(errWindowsRelayRecoveryOperator, err)
	}
	if action.returnsPayload() {
		var observed [windowsRelayResidentFrame + windowsRelayCapacitySelectCommandLimit + windowsRelayRuntimeStatusLimit + 1]byte
		count, err := transport.read(ctx, observed[:])
		if err != nil || int(count) <= len(request) || int(count) > len(request)+windowsRelayRuntimeStatusLimit ||
			!bytes.Equal(observed[:len(request)], request) || !qualify(pipe) || !windowsRelayProcessAlive(process) || ctx.Err() != nil {
			return "", errors.Join(errWindowsRelayRecoveryOperator, err)
		}
		return string(observed[len(request):count]), nil
	}
	var reply [windowsRelayResidentFrame + 1]byte
	count, err = transport.read(ctx, reply[:])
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
