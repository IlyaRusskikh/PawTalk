package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	windowsRelayResidentStatus = 1
	windowsRelayResidentStop   = 2
	windowsRelayResidentNonce  = 16
	windowsRelayResidentID     = 16
	windowsRelayResidentRoot   = 1 + windowsRelayResidentNonce
	windowsRelayResidentRunID  = windowsRelayResidentRoot + sha256.Size
	windowsRelayResidentFrame  = windowsRelayResidentRunID + windowsRelayResidentID
)

type windowsRelayResidentState byte

const (
	windowsRelayResidentUnavailable windowsRelayResidentState = iota
	windowsRelayResidentOwned
	windowsRelayResidentStopping
	windowsRelayResidentDrained
	windowsRelayResidentQuarantined
)

var errWindowsRelayResidentOccupied = errors.New("Windows Relay resident Manager already owns an unreconciled run")

type windowsRelayResidentOwner struct {
	root                          string
	life                          context.Context
	mu                            sync.Mutex
	closing                       bool
	run                           *windowsRelayResidentRun
	community                     *windowsRelayPinnedCommunitySession
	communityCurrent              atomic.Pointer[windowsRelayPinnedCommunitySession]
	communityPinStage             atomic.Uint32
	communityPinLastFailed        atomic.Uint32
	communityPinExitReason        atomic.Uint32
	nativeStatusStage             atomic.Uint32
	nativeOfferStage              atomic.Uint32
	capacityPrepareStage          atomic.Uint32
	capacityPrepareFailed         atomic.Uint32
	capacityContinueStage         atomic.Uint32
	capacityContinueFailed        atomic.Uint32
	capacityContinueProof         atomic.Uint32
	capacitySelectStage           atomic.Uint32
	capacitySelectFailed          atomic.Uint32
	capacityFirstPolicyStage      atomic.Uint32
	capacityFirstPolicyFailed     atomic.Uint32
	capacitySuccessorPolicyStage  atomic.Uint32
	capacitySuccessorPolicyFailed atomic.Uint32
	capacitySuccessorOpenStage    atomic.Uint32
	capacitySuccessorOpenFailed   atomic.Uint32
	capacityOpenConfirmStage      atomic.Uint32
	capacityLiveAuthorityStage    atomic.Uint32
	capacityLiveAuthorityDetail   atomic.Uint32
	capacityRestartFStage         atomic.Uint32
	capacityQuiesceStage          atomic.Uint32
	capacityQuiesceFailed         atomic.Uint32
	capacityMarkerStage           atomic.Uint32
	capacityCutoverStatus         atomic.Uint32
	readyRecoveryStage            atomic.Uint32
}

type windowsRelayResidentRun struct {
	id       [windowsRelayResidentID]byte
	launch   *windowsRelayManagedLaunch
	stopping bool
}

func (run *windowsRelayResidentRun) state() windowsRelayResidentState {
	select {
	case <-run.launch.done:
		if run.launch.err == errWindowsRelayManagedStopRequested {
			return windowsRelayResidentDrained
		}
		return windowsRelayResidentQuarantined
	default:
		if run.stopping {
			return windowsRelayResidentStopping
		}
		return windowsRelayResidentOwned
	}
}

func (owner *windowsRelayResidentOwner) dispatch(operation byte, id [windowsRelayResidentID]byte) (windowsRelayResidentState, [windowsRelayResidentID]byte) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	zero := [windowsRelayResidentID]byte{}
	run := owner.run
	if run == nil || (id != run.id && (operation != windowsRelayResidentStatus || id != zero)) {
		return windowsRelayResidentUnavailable, zero
	}
	switch operation {
	case windowsRelayResidentStop:
		run.stopping = true
		run.launch.cancel(errWindowsRelayManagedStopRequested)
	case windowsRelayResidentStatus:
	default:
		return windowsRelayResidentUnavailable, zero
	}
	return run.state(), run.id
}

// Stop/Shutdown is already authorized by SCM. It stops only a run owned by
// this service incarnation and does so before canceling the service context.
func (owner *windowsRelayResidentOwner) beginShutdown() *windowsRelayManagedLaunch {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	owner.closing = true
	if owner.run == nil {
		return nil
	}
	owner.run.stopping = true
	owner.run.launch.cancel(errWindowsRelayManagedStopRequested)
	return owner.run.launch
}

type windowsRelayResident struct {
	owner          *windowsRelayResidentOwner
	cancel         context.CancelFunc
	done           chan struct{}
	recoveryDone   chan struct{}
	operationsDone chan struct{}
	communityDone  chan struct{}
}

func openWindowsRelayResident(ctx context.Context, root string) *windowsRelayResident {
	system, err := localWindowsRelaySystem()
	root = filepath.Clean(root)
	if err != nil || !windowsRelayExistingParkRoot(root) {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	resident := &windowsRelayResident{
		owner: &windowsRelayResidentOwner{root: root, life: ctx}, cancel: cancel,
		operationsDone: make(chan struct{}),
	}
	resident.recoveryDone = resident.owner.openRecoveryPipe(ctx, system)
	resident.communityDone = make(chan struct{})
	go func() {
		defer close(resident.communityDone)
		runWindowsRelayCommunityHostLifecycle(ctx, resident.owner)
	}()
	go func() {
		defer close(resident.operationsDone)
		resident.owner.collectOperations(ctx, windowsRelayOperationsInterval, func(ctx context.Context, sample []byte) error {
			return persistWindowsRelayOperations(ctx, resident.owner.root, sample)
		})
	}()
	pipe, err := createWindowsRelayResidentPipe(windowsRelayResidentName(root), system)
	if err != nil {
		// The pipe is optional for ordinary Community maintenance.
		return resident
	}
	var process windows.Handle
	current := windows.CurrentProcess()
	if err := windows.DuplicateHandle(current, current, current, &process, windows.SYNCHRONIZE, false, 0); err != nil {
		windows.CloseHandle(pipe)
		return resident
	}
	resident.done = make(chan struct{})
	go func() {
		defer close(resident.done)
		defer windows.CloseHandle(pipe)
		defer windows.CloseHandle(process)
		resident.owner.serve(ctx, &windowsRelayHostPipe{pipe: pipe, process: process}, system)
	}()
	return resident
}

func (resident *windowsRelayResident) close() {
	resident.cancel()
	if resident.done != nil {
		<-resident.done
	}
	if resident.recoveryDone != nil {
		<-resident.recoveryDone
	}
	if resident.operationsDone != nil {
		<-resident.operationsDone
	}
	if resident.communityDone != nil {
		<-resident.communityDone
	}
}

func windowsRelayResidentName(root string) string {
	hash := windowsRelayResidentRootDigest(root)
	return `\\.\pipe\PawTalk.Relay.Resident.v1.` + hex.EncodeToString(hash[:])
}

func windowsRelayResidentRootDigest(root string) [sha256.Size]byte {
	return sha256.Sum256([]byte(strings.ToLower(filepath.Clean(root))))
}

func createWindowsRelayResidentPipe(name string, system *windows.SID) (windows.Handle, error) {
	descriptor, err := windows.SecurityDescriptorFromString("O:" + system.String() + "D:P(A;;0x00120183;;;" + system.String() + ")")
	if err != nil {
		return 0, err
	}
	security := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	return windows.CreateNamedPipe(wide(name),
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE|windows.FILE_FLAG_OVERLAPPED,
		windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_REJECT_REMOTE_CLIENTS,
		1, windowsRelayResidentFrame, windowsRelayResidentFrame, 1000, &security)
}

func (owner *windowsRelayResidentOwner) serve(ctx context.Context, transport *windowsRelayHostPipe, system *windows.SID) {
	serveWindowsRelayLocalPipe(ctx, transport, func() {
		call, cancel := context.WithTimeout(ctx, windowsRelayCallLimit)
		defer cancel()
		owner.exchange(call, transport, system)
	})
}

func serveWindowsRelayLocalPipe(ctx context.Context, transport *windowsRelayHostPipe, exchange func()) {
	for ctx.Err() == nil {
		_, err := transport.overlapped(ctx, func(io *windows.Overlapped, _ *uint32) error {
			err := windows.ConnectNamedPipe(transport.pipe, io)
			if errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
				return nil
			}
			return err
		})
		if err != nil && !errors.Is(err, windows.ERROR_NO_DATA) {
			return
		}
		if err == nil {
			exchange()
		}
		if err := windows.DisconnectNamedPipe(transport.pipe); err != nil && !errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) {
			return
		}
	}
}

func (owner *windowsRelayResidentOwner) exchange(ctx context.Context, transport *windowsRelayHostPipe, system *windows.SID) {
	var request [windowsRelayResidentFrame + 1]byte
	read, err := transport.read(ctx, request[:])
	if err != nil || read != windowsRelayResidentFrame || ctx.Err() != nil ||
		[sha256.Size]byte(request[windowsRelayResidentRoot:windowsRelayResidentRunID]) != windowsRelayResidentRootDigest(owner.root) ||
		!windowsRelayPipeClientIs(transport.pipe, system) || ctx.Err() != nil {
		return
	}
	var id [windowsRelayResidentID]byte
	copy(id[:], request[windowsRelayResidentRunID:])
	state, current := owner.dispatch(request[0], id)
	var reply [windowsRelayResidentFrame]byte
	reply[0] = byte(state)
	copy(reply[1:windowsRelayResidentRunID], request[1:windowsRelayResidentRunID])
	copy(reply[windowsRelayResidentRunID:], current[:])
	wrote, err := transport.write(ctx, reply[:])
	if err == nil && wrote == windowsRelayResidentFrame {
		// Keep the instance until the client consumes the reply and closes.
		_, _ = transport.read(ctx, request[:1])
	}
}
