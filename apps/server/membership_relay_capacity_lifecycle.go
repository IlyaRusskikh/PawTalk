package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"reflect"
	"strconv"
	"strings"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// The opt-in installed starter can construct this driver from an exact Host
// transport and trusted launch policy. Ordinary startup does not select it or
// supply that policy; production OPEN remains closed until the installer
// qualifies P/H/M/F, aggregate quotas and S/C.
var errRelayCapacityLifecycle = errors.New("managed Relay capacity lifecycle is not qualified")
var errRelayCapacityNeutral = errors.New("unqualified neutral Relay capacity channel")
var errRelayCapacityFirstConfirmationPending = errors.New("first Relay capacity confirmation is pending")
var errRelayCapacityHostRefreshPending = errors.New("managed Relay Host policy refresh is pending")

type relayCapacityManagedHost interface {
	poll(context.Context) (*relayCapacityCommand, error)
	getCapacity(context.Context, *relayCapacityCommand, relayHostAuthorityHead, []byte, func() time.Time) (*relayCapacityProofContent, error)
	acknowledgeDrained(context.Context, *relayCapacityCommand) error
}

type relayCapacityBootstrapHost interface {
	bootstrapCapacity(context.Context, *relayCapacityCommand, relayHostAuthorityHead, func() time.Time) (*relayCapacityProofContent, error)
}

type relayCapacityManagedDriver struct {
	host                       relayCapacityManagedHost
	lifecycle                  *relayLifecycleHTTP
	runtime                    *protectedRuntime
	store                      *membershipStore
	scope                      relaypolicy.FriendCodeScope
	roomDir                    string
	clock                      func() time.Time
	readF                      func(context.Context) (relayHostAuthorityHead, error)
	qualify                    func(context.Context, *relayCapacityCommand, *relayCapacityProofContent, relayHostAuthorityHead) error
	ownerForSnapshot           func(relayCapacitySnapshot) (standaloneRelayOwner, error)
	allowFirstBootstrap        bool // only the exact installed Host composition may select this path
	allowSuccessorConfirmation bool // later OPEN commands need separate durable Host confirmation
	allowLiveAuthorityRefresh  bool // exact installed Host session stays closed through a later F advance
}

func newRelayCapacityManagedDriver(host relayCapacityManagedHost, lifecycle *relayLifecycleHTTP,
	runtime *protectedRuntime, scope relaypolicy.FriendCodeScope, roomDir string,
	clock func() time.Time,
	qualify func(context.Context, *relayCapacityCommand, *relayCapacityProofContent, relayHostAuthorityHead) error,
	ownerForSnapshot func(relayCapacitySnapshot) (standaloneRelayOwner, error)) (*relayCapacityManagedDriver, error) {
	if runtime == nil || runtime.store == nil || !validHexID(scope.RelayID, 64) ||
		!validHexID(scope.GenerationID, 64) {
		return nil, errRelayCapacityLifecycle
	}
	authority := relayAuthorityDatabase{db: runtime.store.db, scope: scope, maxRows: relayStartupMaxAuthorityRows}
	driver := &relayCapacityManagedDriver{host: host, lifecycle: lifecycle, runtime: runtime,
		store: runtime.store, scope: scope, roomDir: roomDir, clock: clock,
		readF: authority.readStartupHead, qualify: qualify, ownerForSnapshot: ownerForSnapshot}
	if !driver.ready() {
		return nil, errRelayCapacityLifecycle
	}
	return driver, nil
}

// This opt-in constructor is the only capacity-managed owner composition for
// an ordinary Community process. The trusted launcher must separately supply
// the existing Host observation transport and its qualified policy. Ordinary
// production startup does not select it without that policy.
func newQualifiedRelayCapacityManagedDriver(host relayCapacityManagedHost, lifecycle *relayLifecycleHTTP,
	runtime *protectedRuntime, scope relaypolicy.FriendCodeScope, roomDir string, clock func() time.Time,
	qualify func(context.Context, *relayCapacityCommand, *relayCapacityProofContent, relayHostAuthorityHead) error,
	binding relayHostBinding, genesis string, secret [32]byte, transport standaloneRelayHostTransport,
	policy standaloneRelayPolicy) (*relayCapacityManagedDriver, error) {
	if runtime == nil || runtime.store == nil || scope.RelayID != binding.RelayID || scope.GenerationID != binding.Generation {
		return nil, errRelayCapacityLifecycle
	}
	owner, err := newRelayCapacityQualifiedOwnerFactory(runtime.store, binding, genesis, secret, transport, policy)
	if err != nil {
		return nil, err
	}
	driver, err := newRelayCapacityManagedDriver(host, lifecycle, runtime, scope, roomDir, clock, qualify, owner)
	if err != nil {
		return nil, err
	}
	driver.allowFirstBootstrap = true
	// This qualified Host session can observe later F changes. Its prior OPEN
	// must close and remain closed until a separately witnessed successor C
	// confirms the new F, even when the process itself is unchanged.
	driver.allowSuccessorConfirmation = true
	driver.allowLiveAuthorityRefresh = true
	return driver, nil
}

func (driver *relayCapacityManagedDriver) ready() bool {
	return driver != nil && driver.host != nil && driver.lifecycle != nil && driver.lifecycle.managed &&
		driver.runtime != nil && driver.store != nil && driver.runtime.store == driver.store &&
		validHexID(driver.scope.RelayID, 64) && validHexID(driver.scope.GenerationID, 64) &&
		driver.clock != nil && driver.readF != nil && driver.qualify != nil && driver.ownerForSnapshot != nil
}

func relayCapacityProjectionFromProof(proof *relayCapacityProofContent) ([]byte, error) {
	if proof == nil || proof.record == nil {
		return nil, errRelayCapacityLifecycle
	}
	projection := map[string]any{"schemaVersion": "1"}
	for _, field := range []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration",
		"capacityRevision", "policyDigest", "capacityHeadDigest"} {
		projection[field] = proof.record[field]
	}
	raw, err := json.Marshal(projection)
	if err != nil {
		return nil, errRelayCapacityLifecycle
	}
	if _, err := decodeRelayCapacityProjection(raw); err != nil {
		return nil, errRelayCapacityLifecycle
	}
	return raw, nil
}

func relayCapacitySameProofContent(before, after *relayCapacityProofContent) bool {
	if before == nil || after == nil {
		return false
	}
	for field, value := range before.record {
		switch field {
		case "requestNonce", "issuedAtMS", "expiresAtMS":
			continue
		}
		if !reflect.DeepEqual(value, after.record[field]) {
			return false
		}
	}
	return len(before.record) == len(after.record)
}

// bootstrapInitial is an explicit, closed-only initializer for the first S/C.
// It is not called by run or step. A trusted process bridge must first publish
// the Host's durable first OPEN_INTENT, then call this method. The Host can
// append OPEN_CONFIRMED only after separately observing the committed S/C.
func (driver *relayCapacityManagedDriver) bootstrapInitial(ctx context.Context) error {
	if !driver.ready() || ctx == nil || ctx.Err() != nil {
		return errRelayCapacityLifecycle
	}
	command, err := driver.host.poll(ctx)
	if err != nil {
		return errRelayCapacityLifecycle
	}
	return driver.bootstrapInitialCommand(ctx, command, false)
}

func (driver *relayCapacityManagedDriver) bootstrapInitialCommand(ctx context.Context,
	command *relayCapacityCommand, afterDrain bool) error {
	if !driver.ready() || ctx == nil || ctx.Err() != nil {
		return errRelayCapacityLifecycle
	}
	bootstrap, ok := driver.host.(relayCapacityBootstrapHost)
	if !ok {
		return errRelayCapacityLifecycle
	}
	driver.lifecycle.mu.Lock()
	closed := driver.lifecycle.active == nil && driver.lifecycle.managedClosed &&
		!driver.lifecycle.managedDraining &&
		((!afterDrain && driver.lifecycle.managedRevision == 0 && driver.lifecycle.managedAction == "") ||
			(afterDrain && driver.lifecycle.managedRevision == 1 && driver.lifecycle.managedAction == "DRAIN"))
	driver.lifecycle.mu.Unlock()
	if !closed {
		return errRelayCapacityLifecycle
	}
	if command == nil || command.revision != 2 ||
		relayCapacityString(command.record, "desiredState") != "OPEN" ||
		relayCapacityString(command.record, "capacityRevision") != "1" {
		return errRelayCapacityLifecycle
	}
	localF, err := driver.readF(ctx)
	if err != nil || !localF.valid() || relayCapacityString(command.record, "hostAuthorityHead") != localF.Digest ||
		driver.qualify(ctx, command, nil, localF) != nil {
		return errRelayCapacityLifecycle
	}
	proof, err := bootstrap.bootstrapCapacity(ctx, command, localF, driver.clock)
	if err != nil || driver.qualify(ctx, command, proof, localF) != nil {
		return errRelayCapacityLifecycle
	}
	projection, err := relayCapacityProjectionFromProof(proof)
	if err != nil {
		return errRelayCapacityLifecycle
	}
	commandRaw, err := json.Marshal(command.record)
	if err != nil {
		return errRelayCapacityLifecycle
	}
	// The writer CAS checks the exact absent S/C and full F in one transaction.
	// A stale proof cannot create a second genesis or overwrite another row.
	if err := driver.store.commitRelayCapacityProjectionWithFullF(ctx, projection, commandRaw,
		nil, driver.scope, localF); err != nil {
		return errRelayCapacityLifecycle
	}
	return nil
}

func (driver *relayCapacityManagedDriver) step(ctx context.Context) (result error) {
	stage := "READY"
	defer func() {
		if errors.Is(result, errRelayCapacityLifecycle) {
			result = fmt.Errorf("CAPACITY_%s: %w", stage, result)
		}
	}()
	if !driver.ready() || ctx == nil || ctx.Err() != nil {
		return errRelayCapacityLifecycle
	}
	stage = "POLL"
	command, err := driver.host.poll(ctx)
	if err != nil {
		return err
	}
	if command == nil {
		// IDLE is not an implicit lease extension for an already open Relay.
		stage = "IDLE_DRAIN"
		return driver.lifecycle.drain(ctx)
	}
	stage = "LOCAL_F"
	localF, err := driver.readF(ctx)
	if err != nil || !localF.valid() || relayCapacityString(command.record, "hostAuthorityHead") != localF.Digest {
		return errRelayCapacityLifecycle
	}
	stage = "QUALIFY"
	if err := driver.qualify(ctx, command, nil, localF); err != nil {
		return err
	}
	stage = "PROJECTION"
	prior, err := driver.store.readRelayCapacityProjection(ctx)
	if err != nil {
		if !driver.allowFirstBootstrap || relayCapacityString(command.record, "capacityRevision") != "1" {
			return errRelayCapacityLifecycle
		}
		observedF, state, stateErr := driver.store.readRelayCapacitySchemaStateWithFullF(ctx, driver.scope)
		if stateErr != nil || observedF != localF || state != relayCapacitySchemaEmpty {
			return errRelayCapacityLifecycle
		}
		operation := relayCapacityString(command.record, "operationID")
		switch relayCapacityString(command.record, "desiredState") {
		case "DRAIN":
			if command.revision != 1 {
				return errRelayCapacityLifecycle
			}
			if err := driver.lifecycle.drainManaged(ctx, command.revision, operation, command.digest); err != nil {
				return err
			}
			return driver.host.acknowledgeDrained(ctx, command)
		case "OPEN":
			return driver.bootstrapInitialCommand(ctx, command, true)
		default:
			return errRelayCapacityLifecycle
		}
	}
	if command.revision < prior.revision {
		// Even DRAIN is ordered against the durable C high-water; a lost S is
		// never interpreted as an invitation to accept an old Host command.
		return errRelayCapacityLifecycle
	}
	if command.revision == prior.revision {
		stage = "RETAIN_OPEN"
		if relayCapacityString(command.record, "desiredState") != "OPEN" || command.digest != prior.digest {
			return errRelayCapacityLifecycle
		}
		return driver.retainOpen(ctx, command, localF, prior)
	}
	operation := relayCapacityString(command.record, "operationID")
	switch relayCapacityString(command.record, "desiredState") {
	case "DRAIN":
		stage = "DRAIN"
		if err := driver.lifecycle.drainManaged(ctx, command.revision, operation, command.digest); err != nil {
			return err
		}
		return driver.host.acknowledgeDrained(ctx, command)
	case "OPEN":
		stage = "OPEN"
		return driver.open(ctx, command, localF)
	default:
		return errRelayCapacityLifecycle
	}
}

func (driver *relayCapacityManagedDriver) retainOpen(ctx context.Context, command *relayCapacityCommand,
	localF relayHostAuthorityHead, prior relayCapacityStoredProjection) error {
	proof, err := driver.host.getCapacity(ctx, command, localF, prior.projection, driver.clock)
	policyRevision, policyErr := strconv.ParseUint(relayCapacityString(command.record, "capacityRevision"), 10, 64)
	confirmedTransition := prior.revision == command.revision &&
		(driver.allowFirstBootstrap && command.revision == 2 &&
			relayCapacityString(command.record, "capacityRevision") == "1" ||
			driver.allowSuccessorConfirmation && policyErr == nil && policyRevision >= 2 &&
				policyRevision <= relayHostSafeInteger/2 && command.revision == policyRevision*2)
	if err != nil && confirmedTransition {
		// A failed GET during OPEN_INTENT may only be treated as pending for
		// the same live F. A concurrent F change takes the ordinary closed
		// successor path; this confirmation cannot extend that authority.
		currentF, readErr := driver.readF(ctx)
		if readErr != nil || currentF != localF {
			return fmt.Errorf("CAPACITY_RETAIN_F: %w", errRelayCapacityLifecycle)
		}
		driver.lifecycle.mu.Lock()
		opened := driver.lifecycle.active != nil && !driver.lifecycle.managedClosed &&
			driver.lifecycle.managedAction == "OPEN" &&
			driver.lifecycle.managedRevision == command.revision &&
			driver.lifecycle.managedOperation == relayCapacityString(command.record, "operationID") &&
			driver.lifecycle.managedCommandDigest == command.digest
		closed := driver.lifecycle.active == nil && driver.lifecycle.managedClosed &&
			!driver.lifecycle.managedDraining &&
			(driver.lifecycle.managedRevision == command.revision-1 && driver.lifecycle.managedAction == "DRAIN" ||
				driver.lifecycle.managedRevision == command.revision &&
					(driver.lifecycle.managedAction == "OPEN" || driver.lifecycle.managedAction == "REFRESH"))
		driver.lifecycle.mu.Unlock()
		if opened && driver.lifecycle.pauseManagedForHostRefresh(ctx, false) == nil {
			return errRelayCapacityFirstConfirmationPending
		}
		if closed {
			return errRelayCapacityFirstConfirmationPending
		}
	}
	if err != nil || driver.qualify(ctx, command, proof, localF) != nil {
		return fmt.Errorf("CAPACITY_RETAIN_PROOF: %w", errRelayCapacityLifecycle)
	}
	currentF, err := driver.readF(ctx)
	if err != nil || currentF != localF {
		return fmt.Errorf("CAPACITY_RETAIN_F: %w", errRelayCapacityLifecycle)
	}
	currentS, err := driver.store.readRelayCapacityProjection(ctx)
	if err != nil || !bytes.Equal(currentS.projection, prior.projection) || currentS.digest != command.digest {
		return fmt.Errorf("CAPACITY_RETAIN_S: %w", errRelayCapacityLifecycle)
	}
	driver.lifecycle.mu.Lock()
	opened := driver.lifecycle.active != nil && !driver.lifecycle.managedClosed &&
		driver.lifecycle.managedAction == "OPEN" && driver.lifecycle.managedRevision == command.revision &&
		driver.lifecycle.managedOperation == relayCapacityString(command.record, "operationID") &&
		driver.lifecycle.managedCommandDigest == command.digest
	driver.lifecycle.mu.Unlock()
	if !opened {
		// A first S/C may have been committed while the Relay remained closed.
		// A virgin lifecycle, the first Host DRAIN followed by committed S/C,
		// or a failed preparation of this exact confirmed command may retry.
		// An explicit drain or Host loss closes the lifecycle and fences replay.
		driver.lifecycle.mu.Lock()
		retryable := driver.lifecycle.active == nil && driver.lifecycle.managedClosed &&
			!driver.lifecycle.managedDraining &&
			(driver.lifecycle.managedRevision == 0 && driver.lifecycle.managedAction == "" ||
				confirmedTransition && driver.lifecycle.managedRevision == command.revision-1 &&
					driver.lifecycle.managedAction == "DRAIN" ||
				driver.lifecycle.managedRevision == command.revision &&
					(driver.lifecycle.managedAction == "OPEN" || driver.lifecycle.managedAction == "REFRESH") &&
					driver.lifecycle.managedOperation == relayCapacityString(command.record, "operationID") &&
					driver.lifecycle.managedCommandDigest == command.digest)
		driver.lifecycle.mu.Unlock()
		if !retryable {
			return fmt.Errorf("CAPACITY_RETAIN_RETRY: %w", errRelayCapacityLifecycle)
		}
		if err := driver.openConfirmedProjection(ctx, command, localF, prior, proof); err != nil {
			return fmt.Errorf("CAPACITY_RETAIN_REOPEN: %w", err)
		}
		return nil
	}
	return nil
}

// openConfirmedProjection publishes an already committed S/C only after an
// ordinary fresh Host GET succeeds. Host serves that proof only after its
// durable OPEN_CONFIRMED phase. The callback never writes S/C a second time.
func (driver *relayCapacityManagedDriver) openConfirmedProjection(ctx context.Context,
	command *relayCapacityCommand, localF relayHostAuthorityHead,
	prior relayCapacityStoredProjection, proof *relayCapacityProofContent) error {
	if driver.qualify(ctx, command, proof, localF) != nil {
		return errRelayCapacityLifecycle
	}
	projection, err := relayCapacityProjectionFromProof(proof)
	if err != nil || !bytes.Equal(projection, prior.projection) {
		return errRelayCapacityLifecycle
	}
	snapshot, err := relayCapacitySnapshotFromQualifiedProof(proof)
	if err != nil || snapshot.relayID != driver.scope.RelayID || snapshot.generation != driver.scope.GenerationID {
		return errRelayCapacityLifecycle
	}
	owner, err := driver.ownerForSnapshot(snapshot)
	if err != nil || owner == nil {
		if errors.Is(err, errRelayCapacityHostRefreshPending) {
			return err
		}
		return errRelayCapacityLifecycle
	}
	recheck := func(checkCtx context.Context) error {
		currentF, err := driver.readF(checkCtx)
		if err != nil || currentF != localF {
			return errRelayCapacityLifecycle
		}
		currentS, err := driver.store.readRelayCapacityProjection(checkCtx)
		if err != nil || !bytes.Equal(currentS.projection, prior.projection) ||
			currentS.revision != command.revision || currentS.digest != command.digest {
			return errRelayCapacityLifecycle
		}
		fresh, err := driver.host.getCapacity(checkCtx, command, currentF, prior.projection, driver.clock)
		if err != nil || !relayCapacitySameProofContent(proof, fresh) ||
			driver.qualify(checkCtx, command, fresh, currentF) != nil {
			return errRelayCapacityLifecycle
		}
		return nil
	}
	return driver.lifecycle.openManagedQualified(ctx, driver.runtime, driver.roomDir, owner,
		command.revision, relayCapacityString(command.record, "operationID"), command.digest, recheck)
}

func (driver *relayCapacityManagedDriver) open(ctx context.Context, command *relayCapacityCommand,
	localF relayHostAuthorityHead) error {
	prior, err := driver.store.readRelayCapacityProjection(ctx)
	if err != nil || command.revision <= prior.revision {
		// A missing S is never treated as fresh genesis or a valid retry.
		return errRelayCapacityLifecycle
	}
	proof, err := driver.host.getCapacity(ctx, command, localF, prior.projection, driver.clock)
	if err != nil || driver.qualify(ctx, command, proof, localF) != nil {
		return errRelayCapacityLifecycle
	}
	projection, err := relayCapacityProjectionFromProof(proof)
	if err != nil {
		return err
	}
	snapshot, err := relayCapacitySnapshotFromQualifiedProof(proof)
	if err != nil || snapshot.relayID != driver.scope.RelayID || snapshot.generation != driver.scope.GenerationID {
		return errRelayCapacityLifecycle
	}
	owner, err := driver.ownerForSnapshot(snapshot)
	if err != nil || owner == nil {
		if errors.Is(err, errRelayCapacityHostRefreshPending) {
			return err
		}
		return errRelayCapacityLifecycle
	}
	commandRaw, err := json.Marshal(command.record)
	if err != nil {
		return errRelayCapacityLifecycle
	}
	persist := func(commitCtx context.Context) error {
		currentF, err := driver.readF(commitCtx)
		if err != nil || currentF != localF {
			return errRelayCapacityLifecycle
		}
		currentS, err := driver.store.readRelayCapacityProjection(commitCtx)
		if err != nil || !bytes.Equal(currentS.projection, prior.projection) || currentS.digest != prior.digest {
			return errRelayCapacityLifecycle
		}
		fresh, err := driver.host.getCapacity(commitCtx, command, currentF, prior.projection, driver.clock)
		if err != nil || !relayCapacitySameProofContent(proof, fresh) ||
			driver.qualify(commitCtx, command, fresh, currentF) != nil {
			return errRelayCapacityLifecycle
		}
		return driver.store.commitRelayCapacityProjectionWithFullF(commitCtx, projection, commandRaw,
			prior.projection, driver.scope, currentF)
	}
	return driver.lifecycle.openManagedQualified(ctx, driver.runtime, driver.roomDir, owner,
		command.revision, relayCapacityString(command.record, "operationID"), command.digest, persist)
}

// Host loss closes Relay even if a request is still in flight. Community
// routes stay on the same listener. A timed-out drain retains the closed latch.
func (driver *relayCapacityManagedDriver) run(ctx context.Context, interval time.Duration) error {
	if !driver.ready() || ctx == nil || interval <= 0 {
		return errRelayCapacityLifecycle
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = driver.lifecycle.drain(closeCtx)
	}()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	lastState := ""
	for {
		err := driver.step(ctx)
		state := relayCapacityDriverStateCode(err)
		driver.lifecycle.mu.Lock()
		revision, action, closed := driver.lifecycle.managedRevision, driver.lifecycle.managedAction, driver.lifecycle.managedClosed
		driver.lifecycle.mu.Unlock()
		stateKey := fmt.Sprintf("%s/%d/%s/%t", state, revision, action, closed)
		if stateKey != lastState {
			log.Printf("DM Relay capacity driver state=%s revision=%d action=%s closed=%t", state, revision, action, closed)
			lastState = stateKey
		}
		if err != nil && !errors.Is(err, errRelayCapacityFirstConfirmationPending) {
			if !driver.waitForLiveAuthoritySuccessor(ctx, err) {
				log.Printf("DM Relay capacity driver stopped state=%s", state)
				return err
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func relayCapacityDriverStateCode(err error) string {
	if err == nil {
		return "READY"
	}
	if errors.Is(err, errRelayCapacityFirstConfirmationPending) {
		return "CONFIRM_PENDING"
	}
	var startup *qualifiedRelayStartupError
	if errors.As(err, &startup) && startup.phase >= 0 && startup.phase <= 7 {
		return fmt.Sprintf("CAPACITY_OWNER_PREPARE_PHASE_%d", startup.phase)
	}
	if errors.Is(err, errRelayCapacityNeutral) {
		return "CAPACITY_NEUTRAL"
	}
	code := "OTHER"
	for _, part := range strings.Split(err.Error(), ":") {
		value := strings.TrimSpace(part)
		if strings.HasPrefix(value, "CAPACITY_RETAIN_") || strings.HasPrefix(value, "HOST_") {
			code = value
			continue
		}
		if strings.HasPrefix(value, "CAPACITY_") && code == "OTHER" {
			code = value
		}
	}
	return code
}

// A protected F mutation can race with the preceding OPEN proof. Keep the
// exact process-bound Host session alive while the Relay is closed so Manager
// can observe the new F and publish a separately qualified DRAIN/OPEN pair.
// Any other failure still tears down the session.
func (driver *relayCapacityManagedDriver) waitForLiveAuthoritySuccessor(ctx context.Context, cause error) bool {
	if !driver.allowLiveAuthorityRefresh || ctx.Err() != nil {
		return false
	}
	if !errors.Is(cause, errRelayCapacityHostRefreshPending) && !errors.Is(cause, errRelayDenyPolicyTransport) {
		neutral := errors.Is(cause, errRelayCapacityNeutral)
		if !errors.Is(cause, errRelayCapacityLifecycle) && !neutral {
			return false
		}
		if neutral {
			// A malformed or unavailable neutral channel is never itself an
			// authority proof. Retry it only after this exact old owner has
			// already been synchronously fenced by a writer transition. The
			// first failed poll may have drained that owner while Manager has
			// not yet published its successor DRAIN; keep the exact closed
			// REFRESH retryable across later neutral polls.
			driver.lifecycle.mu.Lock()
			fencedOwner := driver.lifecycle.managed && driver.lifecycle.active != nil &&
				driver.lifecycle.managedClosed && driver.lifecycle.managedAction == "OPEN" &&
				!driver.lifecycle.managedDraining
			pausedOwner := driver.lifecycle.managed && driver.lifecycle.active == nil &&
				driver.lifecycle.managedClosed && driver.lifecycle.managedAction == "REFRESH" &&
				!driver.lifecycle.managedDraining
			pausedRevision, pausedOperation, pausedDigest := driver.lifecycle.managedRevision,
				driver.lifecycle.managedOperation, driver.lifecycle.managedCommandDigest
			driver.lifecycle.mu.Unlock()
			if !fencedOwner && !pausedOwner {
				return false
			}
			if pausedOwner {
				prior, err := driver.store.readRelayCapacityProjection(ctx)
				if err != nil || prior.revision != pausedRevision || prior.digest != pausedDigest {
					return false
				}
				command, err := decodeRelayCapacityCommand(prior.command)
				if err != nil || relayCapacityString(command.record, "desiredState") != "OPEN" ||
					relayCapacityString(command.record, "operationID") != pausedOperation {
					return false
				}
			}
		}
		currentF, err := driver.readF(ctx)
		if err != nil || !currentF.valid() {
			return false
		}
		prior, err := driver.store.readRelayCapacityProjection(ctx)
		if err != nil {
			return false
		}
		command, err := decodeRelayCapacityCommand(prior.command)
		if err != nil || relayCapacityString(command.record, "hostAuthorityHead") == currentF.Digest {
			return false
		}
	}
	return driver.lifecycle.pauseManagedForHostRefresh(ctx,
		errors.Is(cause, errRelayManagedInactivityRecoveryPending)) == nil
}
