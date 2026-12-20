//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayWindowsCapacityQuiesceRequestDomain = "pawtalk/relay-capacity/quiesce-request/v1"
const relayWindowsCapacityQuiesceResponseDomain = "pawtalk/relay-capacity/quiesce-response/v1"
const relayWindowsCapacityQuiesceLimit = 5 * time.Second

// Enable only after Host dispatch, durable writer-stop semantics, and SCM
// stop/verified-exit/relaunch have passed the installed Windows acceptance.
const relayWindowsCapacityQuiesceDispatchReady = true

// Created only after validating the signed legacy capacity-wait response.
// Host emits that response only for an exact operator-authorized artifact.
type relayWindowsCapacityCutoverSignal struct {
	intentDigest string
	operationID  string
	runtimeID    string
	deadline     time.Time
	used         atomic.Bool
}

func decodeRelayWindowsCapacityCutoverSignal(raw []byte, secret [32]byte,
	runtimeInstanceID string) (*relayWindowsCapacityCutoverSignal, error) {
	if secret == [32]byte{} || !validHexID(runtimeInstanceID, 64) ||
		len(raw) == 0 || len(raw) > relayWindowsFrameLimit {
		return nil, errRelayHostObservationDenied
	}
	var response struct {
		Operation         string `json:"operation"`
		Phase             string `json:"phase"`
		IntentDigest      string `json:"intentDigest"`
		OperationID       string `json:"operationID"`
		RuntimeInstanceID string `json:"runtimeInstanceID"`
		MAC               string `json:"mac"`
	}
	if json.Unmarshal(raw, &response) != nil {
		return nil, errRelayHostObservationDenied
	}
	canonical, _ := json.Marshal(response)
	if !bytes.Equal(raw, canonical) || response.Operation != "capacity-cutover-ready" ||
		response.Phase != "QUIESCE_REQUESTED" || !validHexID(response.IntentDigest, 64) ||
		!validHexID(response.OperationID, 64) || response.OperationID == relayCapacityZeroDigest ||
		response.RuntimeInstanceID != runtimeInstanceID || !validHexID(response.MAC, 64) ||
		!hmac.Equal([]byte(response.MAC), []byte(relayWindowsSchemaMAC(secret, relayWindowsSchemaWaitDomain,
			response.Phase, response.IntentDigest, response.OperationID, response.RuntimeInstanceID))) {
		return nil, errRelayHostObservationDenied
	}
	return &relayWindowsCapacityCutoverSignal{intentDigest: response.IntentDigest,
		operationID: response.OperationID, runtimeID: response.RuntimeInstanceID,
		deadline: time.Now().Add(relayWindowsCapacityQuiesceLimit)}, nil
}

type relayWindowsCapacityQuiesceRequest struct {
	Project           string `json:"project"`
	RelayID           string `json:"relayId"`
	Generation        string `json:"generation"`
	RuntimeID         string `json:"runtimeId"`
	RuntimeInstanceID string `json:"runtimeInstanceID"`
	IntentDigest      string `json:"intentDigest"`
	OperationID       string `json:"operationID"`
	Nonce             string `json:"nonce"`
	FRevision         string `json:"fRevision"`
	FOperation        string `json:"fOperation"`
	FDigest           string `json:"fDigest"`
	PolicyDigest      string `json:"policyDigest"`
	IssuedAtMS        string `json:"issuedAtMs"`
	ExpiresAtMS       string `json:"expiresAtMs"`
	MAC               string `json:"mac"`
}

func (request relayWindowsCapacityQuiesceRequest) fields() []string {
	return []string{request.Project, request.RelayID, request.Generation, request.RuntimeID,
		request.RuntimeInstanceID, request.IntentDigest, request.OperationID, request.Nonce,
		request.FRevision, request.FOperation, request.FDigest, request.PolicyDigest,
		request.IssuedAtMS, request.ExpiresAtMS}
}

type relayWindowsCapacityQuiesceLease struct {
	fence *sync.Mutex
	once  sync.Once
}

// Only process shutdown or a separately proven abort may release this fence.
// An ambiguous Host reply cannot safely resume F-affecting writes while the
// old Python authority writer may have been retired durably.
func (lease *relayWindowsCapacityQuiesceLease) releaseAfterShutdownOrAbort() {
	if lease != nil && lease.fence != nil {
		lease.once.Do(lease.fence.Unlock)
	}
}

func (session *relayWindowsOrdinaryAuthoritySession) readQuiesceSnapshot(ctx context.Context,
	store *membershipStore, protocol3 bool) (relayHostAuthorityHead, string, error) {
	if session == nil || store == nil || store.db == nil || !session.binding.valid() ||
		!relayCapacityProjectionSQLiteReady(ctx, store.db) {
		return relayHostAuthorityHead{}, "", errRelayHostObservationDenied
	}
	scope := relaypolicy.FriendCodeScope{RelayID: session.binding.RelayID, GenerationID: session.binding.Generation}
	authority := relayAuthorityDatabase{db: store.db, scope: scope, maxRows: relayStartupMaxAuthorityRows}
	tx, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return relayHostAuthorityHead{}, "", err
	}
	defer tx.Rollback()
	f, err := authority.current(ctx, tx)
	if err != nil {
		return relayHostAuthorityHead{}, "", err
	}
	state, _, err := readRelayCapacitySchemaSnapshotTx(ctx, tx)
	if err != nil || state != relayCapacitySchemaAbsent {
		return relayHostAuthorityHead{}, "", errRelayHostObservationDenied
	}
	// Legacy v2 has no deny-policy artifact. Its signed field is empty; a
	// zero digest would falsely claim a v3 policy snapshot.
	policyDigest := ""
	if protocol3 {
		_, policyDigest, err = readRelayDenyPolicyRows(ctx, tx, authority.maxRows)
		if err != nil {
			return relayHostAuthorityHead{}, "", err
		}
	}
	if err := tx.Commit(); err != nil {
		return relayHostAuthorityHead{}, "", err
	}
	return f, policyDigest, nil
}

// A caller must first verify the signed QUIESCE_REQUESTED signal. The returned
// lease retains the room effect fence, including after any ambiguous send.
// This internal adapter has no normal startup caller or Relay OPEN path.
func (session *relayWindowsOrdinaryAuthoritySession) quiesceCapacityCutoverWithExchange(ctx context.Context,
	store *membershipStore, signal *relayWindowsCapacityCutoverSignal, protocol3 bool,
	runtimeInstanceID string, exchange func(context.Context, []byte) ([]byte, error),
) (*relayWindowsCapacityQuiesceLease, error) {
	if ctx == nil || ctx.Err() != nil || session == nil || store == nil || signal == nil || signal.used.Swap(true) ||
		session.secret == [32]byte{} || !session.binding.valid() ||
		!validHexID(signal.intentDigest, 64) || !validHexID(signal.operationID, 64) ||
		signal.operationID == relayCapacityZeroDigest || signal.runtimeID != runtimeInstanceID ||
		!validHexID(runtimeInstanceID, 64) || !time.Now().Before(signal.deadline) || exchange == nil {
		return nil, errRelayHostObservationDenied
	}
	callCtx, cancel := context.WithTimeout(ctx, relayWindowsCapacityQuiesceLimit)
	defer cancel()
	fence := store.relayEffectFence()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for !fence.TryLock() {
		select {
		case <-callCtx.Done():
			return nil, errRelayHostObservationDenied
		case <-tick.C:
		}
	}
	lease := &relayWindowsCapacityQuiesceLease{fence: fence}
	if !time.Now().Before(signal.deadline) {
		lease.releaseAfterShutdownOrAbort()
		return nil, errRelayHostObservationDenied
	}
	f, policyDigest, err := session.readQuiesceSnapshot(callCtx, store, protocol3)
	if err != nil {
		lease.releaseAfterShutdownOrAbort()
		return nil, err
	}
	if protocol3 {
		scope := relaypolicy.FriendCodeScope{RelayID: session.binding.RelayID,
			GenerationID: session.binding.Generation}
		capability := session.policyProof
		var capErr error
		if !capability.Available || capability.PolicyDigest != policyDigest ||
			!capability.observation.matches(session.binding, scope, f, time.Now()) {
			capability, capErr = queryRelayDenyPolicyCapability(callCtx, session.binding, f, session.secret,
				time.Now, exchange)
		}
		if capErr != nil {
			lease.releaseAfterShutdownOrAbort()
			return nil, fmt.Errorf("%w: cutover capability exchange: %v", errRelayDenyPolicyWire, capErr)
		}
		if !capability.Available {
			lease.releaseAfterShutdownOrAbort()
			return nil, fmt.Errorf("%w: cutover capability unavailable", errRelayDenyPolicyWire)
		}
		if capability.PolicyDigest != policyDigest {
			lease.releaseAfterShutdownOrAbort()
			return nil, fmt.Errorf("%w: cutover policy digest differs", errRelayDenyPolicyWire)
		}
	}
	confirmedF, confirmedDigest, err := session.readQuiesceSnapshot(callCtx, store, protocol3)
	if err != nil || confirmedF != f || confirmedDigest != policyDigest || !time.Now().Before(signal.deadline) {
		lease.releaseAfterShutdownOrAbort()
		return nil, errRelayHostObservationDenied
	}
	nonce, err := randomHex(32)
	if err != nil {
		lease.releaseAfterShutdownOrAbort()
		return nil, err
	}
	nowMS := time.Now().UnixMilli()
	request := relayWindowsCapacityQuiesceRequest{Project: session.binding.Project,
		RelayID: session.binding.RelayID, Generation: session.binding.Generation,
		RuntimeID: session.binding.RuntimeID, RuntimeInstanceID: runtimeInstanceID,
		IntentDigest: signal.intentDigest, OperationID: signal.operationID, Nonce: nonce,
		FRevision: strconv.FormatInt(f.Revision, 10), FOperation: f.Operation, FDigest: f.Digest,
		PolicyDigest: policyDigest, IssuedAtMS: strconv.FormatInt(nowMS, 10),
		ExpiresAtMS: strconv.FormatInt(nowMS+int64(relayWindowsCapacityQuiesceLimit/time.Millisecond), 10)}
	request.MAC = relayWindowsSchemaMAC(session.secret, relayWindowsCapacityQuiesceRequestDomain, request.fields()...)
	wire, err := json.Marshal(struct {
		Operation string                             `json:"operation"`
		Request   relayWindowsCapacityQuiesceRequest `json:"request"`
	}{"capacity-quiesce", request})
	if err != nil || len(wire) > relayWindowsFrameLimit {
		lease.releaseAfterShutdownOrAbort()
		return nil, errRelayHostObservationDenied
	}
	// From this point the Host may have durably stopped the old writer even
	// when its answer is lost. Return the held lease on every error.
	raw, err := exchange(callCtx, wire)
	if err != nil || callCtx.Err() != nil || len(raw) > relayWindowsFrameLimit {
		return lease, errRelayHostObservationDenied
	}
	var receipt struct {
		Operation    string `json:"operation"`
		Nonce        string `json:"nonce"`
		IntentDigest string `json:"intentDigest"`
		MAC          string `json:"mac"`
	}
	if json.Unmarshal(raw, &receipt) != nil {
		return lease, errRelayHostObservationDenied
	}
	canonical, _ := json.Marshal(receipt)
	responseFields := append(request.fields(), "QUIESCED")
	if !bytes.Equal(raw, canonical) || receipt.Operation != "capacity-quiesced" ||
		receipt.Nonce != request.Nonce || receipt.IntentDigest != request.IntentDigest ||
		!validHexID(receipt.MAC, 64) ||
		!hmac.Equal([]byte(receipt.MAC), []byte(relayWindowsSchemaMAC(session.secret,
			relayWindowsCapacityQuiesceResponseDomain, responseFields...))) {
		return lease, errRelayHostObservationDenied
	}
	return lease, nil
}
