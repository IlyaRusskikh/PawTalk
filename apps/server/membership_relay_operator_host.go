package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"

	"pawtalk/server/internal/relaypolicy"
)

const relayOperatorControlOffer byte = 6
const relayOperatorCommandBytes = 1 + 32 + 2 + 2*8 + 6*32
const relayOperatorRequestDomain = "pawtalk-relay-operator-assignment-request-v1"
const relayOperatorReplyDomain = "pawtalk-relay-operator-assignment-reply-v1"

var errRelayOperatorAssignmentUnchanged = errors.New("Relay operator assignment did not change")

type relayHostOperatorCommand struct {
	mutate      bool
	scopes      relaypolicy.RelayOperatorScopes
	revision    int64
	predecessor relayHostAuthorityHead
	operation   string
	device      string
	binding     string
}

func decodeRelayHostOperatorCommand(command []byte, secret [32]byte, binding relayHostBinding) (relayHostOperatorCommand, error) {
	denied := relayHostOperatorCommand{}
	if len(command) != relayOperatorCommandBytes || command[0] != relayOperatorControlOffer || command[33] > 1 || command[34] > 63 ||
		[32]byte(command[1:33]) == ([32]byte{}) || [32]byte(command[115:147]) == ([32]byte{}) ||
		[32]byte(command[147:179]) == ([32]byte{}) || secret == ([32]byte{}) || !binding.valid() {
		return denied, errRelayHostObservationDenied
	}
	request := relayHostOperatorCommand{
		mutate: command[33] == 1, scopes: relaypolicy.RelayOperatorScopes(command[34]),
		revision: int64(binary.BigEndian.Uint64(command[35:43])),
		predecessor: relayHostAuthorityHead{Revision: int64(binary.BigEndian.Uint64(command[43:51])),
			Operation: hex.EncodeToString(command[51:83]), Digest: hex.EncodeToString(command[83:115])},
		operation: hex.EncodeToString(command[115:147]), device: hex.EncodeToString(command[147:179]),
		binding: hex.EncodeToString(command[179:211]),
	}
	noBinding := [32]byte(command[179:211]) == ([32]byte{})
	if !request.predecessor.valid() || request.operation == request.predecessor.Operation || request.revision < 0 ||
		request.revision > relayHostSafeInteger || (request.mutate && noBinding) ||
		(!request.mutate && (!noBinding || request.scopes != 0 || request.revision != 0)) {
		return denied, errRelayHostObservationDenied
	}
	expected, err := relayHostMAC(secret, relayOperatorRequestDomain, binding.Project, binding.RelayID,
		binding.Generation, binding.RuntimeID, hex.EncodeToString(command[:211]))
	if err != nil || !hmac.Equal(command[211:], expected) {
		return denied, errRelayHostObservationDenied
	}
	return request, nil
}

type relayHostOperatorResult struct {
	DeviceID           string                          `json:"deviceId"`
	Binding            string                          `json:"binding"`
	AssignmentRevision int64                           `json:"assignmentRevision"`
	Scopes             relaypolicy.RelayOperatorScopes `json:"scopes"`
	Changed            bool                            `json:"changed"`
	Operation          string                          `json:"operation"`
	Revision           int64                           `json:"revision"`
	HeadOperation      string                          `json:"headOperation"`
	Digest             string                          `json:"digest"`
}

func relayOperatorBindingHash(binding relaypolicy.RelayOperatorBinding) (string, error) {
	frame, err := signatureFrame("pawtalk-relay-operator-device-binding-v1", binding.Room.RelayID, binding.Room.GenerationID,
		binding.CutoverDigest, binding.OriginalProfileID, binding.EffectiveProfileID, binding.DeviceID)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(frame)
	return hex.EncodeToString(digest[:]), nil
}

func collectRelayHostOperatorReply(ctx context.Context, gate *relayAuthorityGate, command []byte,
	samePeer func() bool) (relayHostAuthorityHead, []byte, error) {
	denied := relayHostAuthorityHead{}
	if gate == nil || gate.runtime == nil || gate.operatorAccess == nil || samePeer == nil || !samePeer() || ctx.Err() != nil {
		return denied, nil, errRelayHostObservationDenied
	}
	peer := gate.runtime.hostBinding(gate.project)
	request, err := decodeRelayHostOperatorCommand(command, gate.secret, peer)
	if err != nil {
		return denied, nil, err
	}
	fence := gate.runtime.store.relayEffectFence()
	if !fence.TryLock() {
		return denied, nil, errRelayHostObservationDenied
	}
	held, observation, release, err := gate.holdCurrentFenced(ctx, fence.Unlock)
	if err != nil {
		return denied, nil, err
	}
	defer release()
	head := observation.head
	if head != request.predecessor || !samePeer() || held.Err() != nil {
		return denied, nil, errRelayHostObservationDenied
	}
	result := relayHostOperatorResult{DeviceID: request.device, Operation: request.operation}
	work := func(ctx context.Context, tx *sql.Tx) error {
		if !samePeer() || ctx.Err() != nil {
			return errRelayHostObservationDenied
		}
		binding, err := gate.runtime.store.relayOperatorBinding(ctx, tx, gate.authority.scope, request.device)
		if err != nil {
			return err
		}
		result.Binding, err = relayOperatorBindingHash(binding)
		if err != nil {
			return err
		}
		assignment, err := relaypolicy.ReadRelayOperator(ctx, tx, binding)
		if err != nil || assignment.Retired {
			return errRelayHostObservationDenied
		}
		result.AssignmentRevision, result.Scopes = assignment.Revision, assignment.Scopes
		if !request.mutate {
			return nil
		}
		if result.Binding != request.binding || assignment.Revision != request.revision {
			return errRelayHostObservationDenied
		}
		if assignment.Scopes == request.scopes {
			return errRelayOperatorAssignmentUnchanged
		}
		if err := relaypolicy.EnsureRelayOperatorSchema(ctx, tx); err != nil {
			return err
		}
		if err := verifyRelayWriteBoundary(ctx, tx, []string{relaypolicy.RelayOperatorTable, "relay_server_authority"}, true); err != nil {
			return err
		}
		assignment, changed, err := relaypolicy.SetRelayOperatorScopes(ctx, tx, binding, request.revision, request.scopes)
		if err != nil || !changed {
			return errRelayHostObservationDenied
		}
		result.AssignmentRevision, result.Scopes, result.Changed = assignment.Revision, assignment.Scopes, true
		return nil
	}
	if request.mutate {
		// The initial proof governs PREPARE and SQLite commit. Finalizing that
		// exact committed head may require a new Host proof after it expires.
		// Keep the fence and the bounded request alive through settlement.
		head, err = gate.changeObservedWithSettlement(held, ctx, observation, request.operation, work, nil)
		if errors.Is(err, errRelayOperatorAssignmentUnchanged) && !gate.runtime.authorityUncertain {
			head, err = observation.head, nil
		}
	} else {
		err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
			if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
				return err
			}
			return work(ctx, tx)
		})
	}
	if err != nil || !samePeer() || ctx.Err() != nil || ((!request.mutate || !result.Changed) && held.Err() != nil) {
		return denied, nil, errRelayHostObservationDenied
	}
	result.Revision, result.HeadOperation, result.Digest = head.Revision, head.Operation, head.Digest
	raw, err := json.Marshal(result)
	if err != nil {
		return denied, nil, err
	}
	digest := sha256.Sum256(raw)
	mac, err := relayHostMAC(gate.secret, relayOperatorReplyDomain, peer.Project, peer.RelayID, peer.Generation, peer.RuntimeID,
		strconv.FormatInt(head.Revision, 10), head.Operation, head.Digest, hex.EncodeToString(command), hex.EncodeToString(digest[:]))
	return head, append(mac, raw...), err
}
