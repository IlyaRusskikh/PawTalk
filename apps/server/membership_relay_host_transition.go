package main

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayHostPrepare                  = "prepare"
	relayHostFinalize                 = "finalize"
	relayHostTransitionRequestDomain  = "pawtalk-relay-host-transition-request-v1"
	relayHostTransitionResponseDomain = "pawtalk-relay-host-transition-response-v1"
)

type relayHostTransitionRequest struct {
	relayHostBinding
	Nonce       string                 `json:"nonce"`
	Action      string                 `json:"action"`
	Predecessor relayHostAuthorityHead `json:"predecessor"`
	Successor   relayHostAuthorityHead `json:"successor"`
	IssuedAtMS  int64                  `json:"issuedAtMs"`
	ExpiresAtMS int64                  `json:"expiresAtMs"`
	MAC         string                 `json:"mac"`
}

func (request relayHostTransitionRequest) mac(secret [32]byte, domain string) ([]byte, error) {
	return relayHostMAC(secret, domain, request.Project, request.RelayID, request.Generation,
		request.RuntimeID, request.Nonce, request.Action,
		strconv.FormatInt(request.Predecessor.Revision, 10), request.Predecessor.Operation, request.Predecessor.Digest,
		strconv.FormatInt(request.Successor.Revision, 10), request.Successor.Operation, request.Successor.Digest,
		strconv.FormatInt(request.IssuedAtMS, 10), strconv.FormatInt(request.ExpiresAtMS, 10))
}

type exchangeRelayHostTransition func(context.Context, relayHostTransitionRequest) (relayHostObservationResponse, error)

func queryRelayHostTransition(ctx context.Context, binding relayHostBinding, action string,
	predecessor, successor relayHostAuthorityHead, secret [32]byte, clock func() time.Time,
	exchange exchangeRelayHostTransition) error {
	if !binding.valid() || (action != relayHostPrepare && action != relayHostFinalize) ||
		!predecessor.valid() || !successor.valid() || successor.Revision != predecessor.Revision+1 ||
		successor.Operation == predecessor.Operation || secret == [32]byte{} || clock == nil ||
		exchange == nil || ctx.Err() != nil {
		return errRelayHostObservationDenied
	}
	deadline := time.Now().Add(relayHostObservationMaxMillis * time.Millisecond)
	nowMS := clock().UnixMilli()
	if nowMS <= 0 || nowMS > relayHostSafeInteger-relayHostObservationMaxMillis {
		return errRelayHostObservationDenied
	}
	nonce, err := randomHex(32)
	if err != nil {
		return err
	}
	request := relayHostTransitionRequest{relayHostBinding: binding, Nonce: nonce, Action: action,
		Predecessor: predecessor, Successor: successor, IssuedAtMS: nowMS,
		ExpiresAtMS: nowMS + relayHostObservationMaxMillis}
	mac, err := request.mac(secret, relayHostTransitionRequestDomain)
	if err != nil {
		return err
	}
	request.MAC = hex.EncodeToString(mac)
	callCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	response, err := exchange(callCtx, request)
	if err != nil {
		return err
	}
	if !validHexID(response.MAC, 64) {
		return errRelayHostObservationDenied
	}
	proof, err := hex.DecodeString(response.MAC)
	if err != nil {
		return errRelayHostObservationDenied
	}
	expected, err := request.mac(secret, relayHostTransitionResponseDomain)
	afterMS := clock().UnixMilli()
	if err != nil || !hmac.Equal(proof, expected) || callCtx.Err() != nil || !time.Now().Before(deadline) ||
		afterMS < nowMS || afterMS >= request.ExpiresAtMS {
		return errRelayHostObservationDenied
	}
	return nil
}

// The authenticated runtime orders local authority mutations and
// checked SQLite operations. The host must fence competing runtime instances.
// Callbacks may only do bounded database work and must not reenter the gate or stop the runtime.
type relayAuthorityGate struct {
	authority        relayAuthorityDatabase
	runtime          *relaySessionRuntime
	project          string
	secret           [32]byte
	clock            func() time.Time
	observe          exchangeRelayHostObservation
	transition       exchangeRelayHostTransition
	denyPolicy       exchangeRelayDenyPolicy      // non-nil only after signed v3 startup qualification
	pausedIngress    *relayIngressPausePolicy     // read and changed only under the room effect fence
	intakeControl    *relayIngressPausePolicy     // immutable bound selected by the qualified launch owner
	operatorAccess   *relaypolicy.AdmissionPolicy // immutable policy selected by the qualified launch owner
	invitePolicy     *relayInvitationPolicy       // explicit policy for qualified standalone owners
	resourcePressure *relayPressureState
	operations       *relayOperations
	grantActivity    *relayGrantActivityBuffer
	grantInactivity  *relayGrantInactivity
	operatorDenials  *relayOperatorDenialLimiter
	// Capacity owners install a fast, nonblocking admission fence. It runs
	// before Host PREPARE so a changed F cannot leave the old OPEN serving.
	closeCapacityAdmission func()
}

func (gate *relayAuthorityGate) observeCurrent(ctx context.Context) (relayHostAuthorityHead, verifiedRelayHostObservation, error) {
	var head relayHostAuthorityHead
	var observation verifiedRelayHostObservation
	var localPolicyDigest string
	if gate.runtime.authorityUncertain || gate.runtime.store.db != gate.authority.db ||
		gate.runtime.scope != gate.authority.scope || !gate.authority.valid() {
		return head, observation, errRelayHostObservationDenied
	}
	err := gate.authorityTransaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		head, err = gate.authority.current(ctx, tx)
		if err == nil && gate.denyPolicy != nil {
			_, localPolicyDigest, err = readRelayDenyPolicyRows(ctx, tx, gate.authority.maxRows)
		}
		return err
	})
	if err != nil {
		return head, observation, err
	}
	if gate.denyPolicy == nil {
		observation, err = queryRelayHostObservation(ctx, gate.runtime.hostBinding(gate.project), head,
			gate.secret, gate.clock, gate.observe)
	} else {
		capability, queryErr := queryRelayDenyPolicyCapability(ctx, gate.runtime.hostBinding(gate.project), head,
			gate.secret, gate.clock, gate.denyPolicy)
		if queryErr != nil {
			return head, observation, fmt.Errorf("deny capability query: %w: %w", errRelayDenyPolicyWire, queryErr)
		}
		if !capability.Available {
			return head, observation, fmt.Errorf("deny capability unavailable: %w", errRelayDenyPolicyWire)
		}
		if capability.PolicyDigest != localPolicyDigest {
			return head, observation, fmt.Errorf("deny capability policy mismatch: %w", errRelayDenyPolicyWire)
		}
		observation = capability.observation
		err = gate.authorityTransaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
			current, checkErr := gate.authority.current(ctx, tx)
			if checkErr != nil || current != head {
				return errRelayServerAuthorityMismatch
			}
			_, digest, checkErr := readRelayDenyPolicyRows(ctx, tx, gate.authority.maxRows)
			if checkErr != nil || digest != localPolicyDigest {
				return fmt.Errorf("deny capability local recheck: %w", errRelayDenyPolicyWire)
			}
			return nil
		})
	}
	if err == nil && !gate.runtime.matchesHostObservation(gate.project, head, observation) {
		err = errRelayHostObservationDenied
	}
	return head, observation, err
}

func (gate *relayAuthorityGate) authorityTransaction(ctx context.Context, work relayAuthorityMutation) error {
	tx, err := beginCommunityDisclosure(ctx, gate.authority.db)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := work(ctx, tx); err != nil {
		return err
	}
	return commitCommunityDisclosure(ctx, gate.authority.db, tx)
}

// holdCurrent bounds the protected effect to the fresh host proof. The
// caller releases the room fence only after all protected activity stops.
func (gate *relayAuthorityGate) holdCurrent(ctx context.Context) (context.Context, verifiedRelayHostObservation, func(), error) {
	if gate == nil || gate.runtime == nil {
		return nil, verifiedRelayHostObservation{}, nil, errRelayHostObservationDenied
	}
	fence := gate.runtime.store.relayEffectFence()
	fence.Lock()
	return gate.holdCurrentFenced(ctx, fence.Unlock)
}

func (gate *relayAuthorityGate) holdCurrentFenced(ctx context.Context, unlock func()) (context.Context, verifiedRelayHostObservation, func(), error) {
	if err := ctx.Err(); err != nil {
		unlock()
		return nil, verifiedRelayHostObservation{}, nil, err
	}
	_, observation, err := gate.observeCurrent(ctx)
	if err != nil {
		unlock()
		return nil, verifiedRelayHostObservation{}, nil, err
	}
	bounded, cancel := context.WithDeadline(ctx, observation.deadline)
	return bounded, observation, func() {
		cancel()
		unlock()
	}, nil
}

func (gate *relayAuthorityGate) withCurrent(ctx context.Context, work relayAuthorityMutation) error {
	return gate.withCurrentCommitted(ctx, work, nil)
}

// committed may record a local observation after successful durable work,
// while the same room fence still excludes revocation and sampling.
func (gate *relayAuthorityGate) withCurrentCommitted(ctx context.Context, work relayAuthorityMutation, committed func()) error {
	if work == nil || gate.runtime == nil {
		return errRelayHostObservationDenied
	}
	fence := gate.runtime.store.relayEffectFence()
	fence.Lock()
	defer fence.Unlock()
	_, observation, err := gate.observeCurrent(ctx)
	if err != nil {
		return err
	}
	err = gate.authorityTransaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		if err := work(ctx, tx); err != nil {
			return err
		}
		// Roll back if the callback modified authority or the proof expired.
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
	})
	if err == nil && committed != nil {
		committed()
	}
	return err
}

func (gate *relayAuthorityGate) change(ctx context.Context, operation string, mutate relayAuthorityMutation) (relayHostAuthorityHead, error) {
	if gate.runtime == nil {
		return relayHostAuthorityHead{}, errRelayHostObservationDenied
	}
	fence := gate.runtime.store.relayEffectFence()
	fence.Lock()
	defer fence.Unlock()
	_, observation, err := gate.observeCurrent(ctx)
	if err != nil {
		if gate.denyPolicy != nil {
			return relayHostAuthorityHead{}, fmt.Errorf("v3 authority before mutation: %w", err)
		}
		return relayHostAuthorityHead{}, err
	}
	return gate.changeObserved(ctx, observation, operation, mutate)
}

// changeObserved runs only while the caller holds the room effect fence.
// Stay fenced through any subsequent effect that depends on the new head.
func (gate *relayAuthorityGate) changeObserved(ctx context.Context, observation verifiedRelayHostObservation,
	operation string, mutate relayAuthorityMutation) (relayHostAuthorityHead, error) {
	return gate.changeObservedWithDeny(ctx, observation, operation, mutate, nil)
}

func (gate *relayAuthorityGate) changeObservedWithDeny(ctx context.Context, observation verifiedRelayHostObservation,
	operation string, mutate relayAuthorityMutation, change *relayDenyPolicyChange) (result relayHostAuthorityHead, resultErr error) {
	return gate.changeObservedWithSettlement(ctx, nil, observation, operation, mutate, change)
}

// settlement may outlive the initial observation only after SQLite has
// committed the exact Host PREPARED transition. The caller must keep the
// effect fence and a bounded request context until fresh successor proof is
// verified. Planning, PREPARE and SQLite commit still use the original proof.
func (gate *relayAuthorityGate) changeObservedWithSettlement(ctx, settlement context.Context,
	observation verifiedRelayHostObservation, operation string, mutate relayAuthorityMutation,
	change *relayDenyPolicyChange) (result relayHostAuthorityHead, resultErr error) {
	return gate.changeObservedWithSettlementMode(ctx, settlement, observation, operation, mutate, change, true)
}

func (gate *relayAuthorityGate) changeObservedWithSettlementMode(ctx, settlement context.Context,
	observation verifiedRelayHostObservation, operation string, mutate relayAuthorityMutation,
	change *relayDenyPolicyChange, includeActivity bool) (result relayHostAuthorityHead, resultErr error) {
	var activity []relayPendingGrantActivity
	if includeActivity && gate.grantActivity != nil {
		activity = gate.grantActivity.prefix()
		if len(activity) != 0 {
			now := gate.clock()
			original := mutate
			mutate = func(ctx context.Context, tx *sql.Tx) error {
				if err := original(ctx, tx); err != nil {
					return err
				}
				if err := verifyRelayWriteBoundary(ctx, tx, []string{relaypolicy.GrantActivityTable}, true); err != nil {
					return err
				}
				for _, entry := range activity {
					if _, err := relaypolicy.StoreGrantActivity(ctx, tx, gate.authority.scope, now,
						entry.profile, entry.grant, entry.GrantActivity); err != nil {
						return err
					}
				}
				return nil
			}
		}
	}
	stage := 0
	defer func() {
		if gate.denyPolicy == nil || stage < 2 || resultErr == nil {
			return
		}
		reason := "other"
		switch {
		case errors.Is(resultErr, context.DeadlineExceeded), errors.Is(ctx.Err(), context.DeadlineExceeded):
			reason = "deadline"
		case errors.Is(resultErr, context.Canceled), errors.Is(ctx.Err(), context.Canceled):
			reason = "canceled"
		case errors.Is(resultErr, errRelayServerAuthorityMismatch):
			reason = "server-authority"
		case errors.Is(resultErr, errRelayDenyPolicyWire):
			reason = "deny-policy"
		case errors.Is(resultErr, errRelayHostObservationDenied):
			reason = "host-observation"
		}
		log.Printf("DM Relay protected authority transition stopped: stage=%d reason=%s.", stage, reason)
	}()
	predecessor := observation.head
	var nextPolicyDigest string
	if gate.denyPolicy != nil {
		var err error
		nextPolicyDigest, err = gate.nextDenyPolicyDigest(ctx, predecessor, change)
		if err != nil {
			return relayHostAuthorityHead{}, err
		}
		original := mutate
		mutate = func(ctx context.Context, tx *sql.Tx) error {
			if err := original(ctx, tx); err != nil {
				return err
			}
			_, digest, err := readRelayDenyPolicyRows(ctx, tx, gate.authority.maxRows)
			if err != nil || digest != nextPolicyDigest {
				return errRelayDenyPolicyWire
			}
			return nil
		}
	}
	successor, err := gate.authority.plan(ctx, predecessor, operation, mutate)
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	if err := ctx.Err(); err != nil {
		return relayHostAuthorityHead{}, err
	}
	// An authenticated operation has crossed the planning boundary. A client
	// disconnect must not strand an ambiguous Host PREPARE and leave the Relay
	// closed indefinitely. Keep the effect fence and the original signed proof
	// deadline while settling the exact operation; never extend its authority.
	inflightDeadline := observation.deadline
	if callerDeadline, ok := ctx.Deadline(); ok && callerDeadline.Before(inflightDeadline) {
		inflightDeadline = callerDeadline
	}
	inflight, cancelInflight := context.WithDeadline(context.WithoutCancel(ctx), inflightDeadline)
	defer cancelInflight()
	if err := inflight.Err(); err != nil {
		return relayHostAuthorityHead{}, err
	}
	if settlement == nil {
		settlement = inflight
	}
	stage = 2
	if (gate.transition == nil && gate.denyPolicy == nil) ||
		!gate.runtime.matchesHostObservation(gate.project, predecessor, observation) {
		if gate.denyPolicy != nil {
			return relayHostAuthorityHead{}, fmt.Errorf("v3 authority after planning: %w", errRelayHostObservationDenied)
		}
		return relayHostAuthorityHead{}, errRelayHostObservationDenied
	}

	// A lost response can hide a durable host write. Leave this gate closed
	// until the runtime is recovered regardless of which later step failed.
	gate.runtime.authorityUncertain = true
	if gate.closeCapacityAdmission != nil {
		gate.closeCapacityAdmission()
	}
	defer func() {
		if gate.runtime.authorityUncertain {
			gate.recordOperation(relayOperationAuthorityUncertain, 1)
		}
	}()
	binding := gate.runtime.hostBinding(gate.project)
	transition := func(action string) error {
		if gate.denyPolicy != nil {
			return queryRelayDenyPolicyTransition(inflight, binding, action, predecessor, successor,
				nextPolicyDigest, change, gate.secret, gate.clock, gate.denyPolicy)
		}
		return queryRelayHostTransition(inflight, binding, action, predecessor, successor,
			gate.secret, gate.clock, gate.transition)
	}
	if err := transition(relayHostPrepare); err != nil {
		return relayHostAuthorityHead{}, err
	}
	stage = 3
	if !gate.runtime.matchesHostObservation(gate.project, predecessor, observation) {
		if gate.denyPolicy != nil {
			return relayHostAuthorityHead{}, fmt.Errorf("v3 authority after Host PREPARE: %w", errRelayHostObservationDenied)
		}
		return relayHostAuthorityHead{}, errRelayHostObservationDenied
	}
	if err := gate.authority.commitPrepared(inflight, predecessor, successor, mutate); err != nil {
		return relayHostAuthorityHead{}, err
	}
	stage = 4
	if settlement == nil || settlement.Err() != nil {
		return relayHostAuthorityHead{}, errRelayHostObservationDenied
	}
	settleTransition := func(action string) error {
		if gate.denyPolicy != nil {
			return queryRelayDenyPolicyTransition(settlement, binding, action, predecessor, successor,
				nextPolicyDigest, change, gate.secret, gate.clock, gate.denyPolicy)
		}
		return queryRelayHostTransition(settlement, binding, action, predecessor, successor,
			gate.secret, gate.clock, gate.transition)
	}
	finalizeErr := settleTransition(relayHostFinalize)
	stage = 5
	if finalizeErr != nil && gate.denyPolicy == nil {
		return relayHostAuthorityHead{}, finalizeErr
	}
	var finalized verifiedRelayHostObservation
	if gate.denyPolicy == nil {
		finalized, err = queryRelayHostObservation(settlement, binding, successor, gate.secret, gate.clock, gate.observe)
	} else {
		capability, queryErr := queryRelayDenyPolicyCapability(settlement, binding, successor,
			gate.secret, gate.clock, gate.denyPolicy)
		if queryErr != nil || !capability.Available || capability.PolicyDigest != nextPolicyDigest {
			if finalizeErr != nil {
				return relayHostAuthorityHead{}, finalizeErr
			}
			return relayHostAuthorityHead{}, errRelayDenyPolicyWire
		}
		finalized = capability.observation
	}
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	stage = 6
	err = gate.authorityTransaction(settlement, func(ctx context.Context, tx *sql.Tx) error {
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, finalized)
	})
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	stage = 7
	gate.runtime.authorityUncertain = false
	gate.grantActivity.committedPrefix(activity)
	return successor, nil
}
