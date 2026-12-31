package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"golang.org/x/sys/windows"
)

const windowsRelayRuntimeStatusLimit = 4096
const windowsRelayRuntimeStatusTimeout = 2 * time.Second
const windowsRelayInventoryCursorLimit = 408

type windowsRelayObservation byte

const (
	windowsRelayStatusObservation windowsRelayObservation = iota + 1
	windowsRelayOperationsObservation
	windowsRelayInventoryObservation
	windowsRelayIntakeObservation
	windowsRelayOperatorObservation
	windowsRelayCommunityGuardObservation
)

func validWindowsRelayInventoryCursor(cursor string) bool {
	if len(cursor) > windowsRelayInventoryCursorLimit {
		return false
	}
	for _, c := range []byte(cursor) {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

type windowsRelayRuntimeStatusRequest struct {
	ctx         context.Context
	observation windowsRelayObservation
	cursor      string
	reply       chan []byte
}

func (launch *windowsRelayManagedLaunch) readRuntimeObservation(ctx context.Context, observation windowsRelayObservation, cursor string, wait bool) []byte {
	if launch.status == nil || ctx.Err() != nil {
		return nil
	}
	request := windowsRelayRuntimeStatusRequest{ctx: ctx, observation: observation, cursor: cursor, reply: make(chan []byte, 1)}
	if wait {
		select {
		case launch.status <- request:
		case <-launch.done:
			return nil
		case <-ctx.Done():
			return nil
		}
	} else {
		select {
		case launch.status <- request:
		default:
			return nil
		}
	}
	select {
	case result := <-request.reply:
		return result
	case <-launch.done:
		return nil
	case <-ctx.Done():
		return nil
	}
}

func (owner *windowsRelayResidentOwner) observeRuntime(ctx context.Context, observation windowsRelayObservation) []byte {
	return owner.observeRuntimePage(ctx, observation, "")
}

func (owner *windowsRelayResidentOwner) observeInventory(ctx context.Context, cursor string) []byte {
	return owner.observeRuntimePage(ctx, windowsRelayInventoryObservation, cursor)
}

func (owner *windowsRelayResidentOwner) observeRuntimePage(ctx context.Context, observation windowsRelayObservation, cursor string) []byte {
	owner.mu.Lock()
	run := owner.run
	owned := !owner.closing && run != nil && run.state() == windowsRelayResidentOwned
	owner.mu.Unlock()
	if !owned {
		return owner.observeNativeCommunityRuntime(ctx, observation, cursor)
	}
	result := run.launch.readRuntimeObservation(ctx, observation, cursor, true)
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.closing || owner.run != run || run.state() != windowsRelayResidentOwned || ctx.Err() != nil {
		return nil
	}
	return result
}

// After native F cutover, the ordinary Server belongs to the pinned Community
// session rather than the legacy resident run. Reuse its authenticated status
// pipe; serialize offers so independent Manager views cannot collide on the
// one exact per-process endpoint.
func (owner *windowsRelayResidentOwner) observeNativeCommunityRuntime(ctx context.Context,
	observation windowsRelayObservation, cursor string) []byte {
	owner.nativeStatusStage.Store(1)
	active := owner.communityCurrent.Load()
	if active == nil || !active.plan.native || active.session == nil || active.host == nil ||
		owner.life.Err() != nil || ctx.Err() != nil {
		return nil
	}
	active.observationMu.Lock()
	defer active.observationMu.Unlock()
	if owner.communityCurrent.Load() != active || !active.live() || !active.host.matchesPinnedProcess() {
		return nil
	}
	owner.nativeStatusStage.Store(2)
	active.session.mu.Lock()
	binding, secret := active.session.binding, active.session.secret
	runtime := active.session.runtimeID
	issued := active.session.issued && active.session.genesis == "" && active.session.native
	active.session.mu.Unlock()
	defer clear(secret[:])
	if !issued || secret == ([32]byte{}) || binding != active.plan.binding {
		return nil
	}
	owner.nativeStatusStage.Store(3)
	statusHost := *active.host
	statusHost.statusStage = &owner.nativeOfferStage
	result := observeWindowsRelayChildRuntime(ctx, &statusHost, binding, active.plan.stateBinding,
		secret, observation, cursor)
	if len(result) == 0 {
		return nil
	}
	owner.nativeStatusStage.Store(4)
	active.session.mu.Lock()
	same := active.session.issued && active.session.native && active.session.runtimeID == runtime &&
		active.session.binding == binding && active.session.secret == secret
	active.session.mu.Unlock()
	if !same || owner.communityCurrent.Load() != active || !active.live() ||
		!active.host.matchesPinnedProcess() || owner.life.Err() != nil || ctx.Err() != nil {
		return nil
	}
	owner.nativeStatusStage.Store(5)
	return result
}

func observeWindowsRelayChildRuntime(ctx context.Context, host *windowsRelayHostPipe, binding windowsRelayWorkerBinding,
	stateBinding string, secret [32]byte, observation windowsRelayObservation, cursor string) []byte {
	if observation == windowsRelayIntakeObservation {
		return controlWindowsRelayChildIntake(ctx, host, binding, stateBinding, secret, cursor)
	}
	if observation == windowsRelayOperatorObservation {
		return controlWindowsRelayChildOperator(ctx, host, binding, stateBinding, secret, cursor)
	}
	const statusDomain = "pawtalk-relay-runtime-status-reply-v1"
	var extended [33]byte
	domain := statusDomain
	switch observation {
	case windowsRelayStatusObservation:
		extended[0] = 2 // Optional disk resource snapshot.
	case windowsRelayOperationsObservation:
		extended[0] = 3
		domain = "pawtalk-relay-operations-reply-v1"
	case windowsRelayInventoryObservation:
		extended[0] = 4
		domain = "pawtalk-relay-grant-inventory-reply-v1"
	case windowsRelayCommunityGuardObservation:
		extended[0] = 7
		domain = "pawtalk-community-disclosure-guard-live-reply-v1"
	default:
		return nil
	}
	if _, err := rand.Read(extended[1:]); err != nil {
		return nil
	}
	challenge := extended[:]
	if observation == windowsRelayInventoryObservation {
		if !validWindowsRelayInventoryCursor(cursor) {
			return nil
		}
		challenge = append(challenge, cursor...)
	}
	result, cleanClose := observeWindowsRelayChildRuntimeOffer(ctx, host, binding, stateBinding, secret, challenge, domain)
	if !cleanClose || observation != windowsRelayStatusObservation {
		return result
	}
	// Only a previously authenticated peer closing before its first reply
	// byte can indicate an older worker. A partial reply never downgrades.
	var legacy [32]byte
	if _, err := rand.Read(legacy[:]); err != nil {
		return nil
	}
	result, _ = observeWindowsRelayChildRuntimeOffer(ctx, host, binding, stateBinding, secret, legacy[:], statusDomain)
	return result
}

func observeWindowsRelayChildRuntimeOffer(ctx context.Context, host *windowsRelayHostPipe, binding windowsRelayWorkerBinding,
	stateBinding string, secret [32]byte, nonce []byte, domain string) ([]byte, bool) {
	if host.statusStage != nil {
		host.statusStage.Store(1)
	}
	if ctx.Err() != nil || !windowsRelayProcessAlive(host.process) || !windowsRelayLaunchHex(stateBinding, 64) {
		return nil, false
	}
	descriptor, err := windows.GetSecurityInfo(host.pipe, windows.SE_KERNEL_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, false
	}
	if host.statusStage != nil {
		host.statusStage.Store(2)
	}
	pipe, err := createWindowsRelayRecoveryPipe(host.name+".status", descriptor)
	if err != nil {
		return nil, false
	}
	if host.statusStage != nil {
		host.statusStage.Store(3)
	}
	defer windows.CloseHandle(pipe)
	transport := windowsRelayHostPipe{pipe: pipe, process: host.process, pid: host.pid}
	if _, err := transport.overlapped(ctx, func(io *windows.Overlapped, _ *uint32) error {
		err := windows.ConnectNamedPipe(pipe, io)
		if errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			return nil
		}
		return err
	}); err != nil {
		if host.statusStage != nil {
			host.statusStage.Store(31)
		}
		return nil, false
	}
	if !transport.matchesPeer() {
		if host.statusStage != nil {
			host.statusStage.Store(32)
		}
		return nil, false
	}
	if host.statusStage != nil {
		host.statusStage.Store(4)
	}
	if count, err := transport.write(ctx, nonce); err != nil || count != uint32(len(nonce)) {
		return nil, false
	}
	if host.statusStage != nil {
		host.statusStage.Store(5)
	}
	var response [windowsRelayRuntimeStatusLimit + 1]byte
	count, err := transport.read(ctx, response[:])
	if errors.Is(err, windows.ERROR_BROKEN_PIPE) && count == 0 && ctx.Err() == nil && windowsRelayProcessAlive(host.process) {
		return nil, true
	}
	if err != nil || count <= 104 || count > windowsRelayRuntimeStatusLimit || ctx.Err() != nil || !transport.matchesPeer() {
		return nil, false
	}
	if host.statusStage != nil {
		host.statusStage.Store(6)
	}
	revision := binary.BigEndian.Uint64(response[:8])
	if revision == 0 || revision > 1<<53-1 {
		return nil, false
	}
	operation, digest := hex.EncodeToString(response[8:40]), hex.EncodeToString(response[40:72])
	payload := response[104:count]
	digestPayload := sha256.Sum256(payload)
	mac := windowsRelayRuntimeMAC(secret, domain, binding, strconv.FormatUint(revision, 10), operation, digest,
		hex.EncodeToString(nonce), hex.EncodeToString(digestPayload[:]))
	if !hmac.Equal(mac, response[72:104]) {
		return nil, false
	}
	if host.statusStage != nil {
		host.statusStage.Store(7)
	}
	// This private envelope goes to the installed Manager decoder for exact
	// comparison with its fresh durable room and Host Authority state.
	encoded, err := json.Marshal(map[string]any{"binding": binding, "stateBinding": stateBinding,
		"head": map[string]any{"revision": revision, "operation": operation, "digest": digest}, "sample": json.RawMessage(payload)})
	if err != nil || len(encoded) > windowsRelayRuntimeStatusLimit {
		return nil, false
	}
	return encoded, false
}
