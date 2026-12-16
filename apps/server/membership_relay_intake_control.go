package main

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strconv"
)

const relayIntakeModeTable = "relay_intake_mode"
const relayIntakeControlOffer byte = 5
const relayIntakeCommandBytes = 1 + 32 + 1 + 8 + 4*32

const relayIntakeRunning = "running"
const relayIntakePaused = "paused-ingress"

func (gate *relayAuthorityGate) loadRelayIntakeMode(ctx context.Context) error {
	return gate.authorityTransaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		present, err := relayStrictRouteTablePresent(ctx, tx, relayIntakeModeTable)
		if err != nil || !present {
			return err
		}
		var mode string
		scope := gate.authority.scope
		err = tx.QueryRowContext(ctx, `SELECT mode FROM main.relay_intake_mode WHERE relay_id=? AND generation_id=?`,
			scope.RelayID, scope.GenerationID).Scan(&mode)
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil || gate.intakeControl == nil || (mode != relayIntakeRunning && mode != relayIntakePaused) {
			return errRelayHostObservationDenied
		}
		// Called once during standalone startup, before the gate is exposed.
		// Keep the fence-owned policy pointer consistent with the durable mode.
		gate.pausedIngress = nil
		if mode == relayIntakePaused {
			gate.pausedIngress = gate.intakeControl
		}
		return nil
	})
}

type relayIntakeResult struct {
	Mode      string `json:"mode"`
	Operation string `json:"operation"`
	Changed   bool   `json:"changed"`
	Revision  int64  `json:"revision"`
	HeadID    string `json:"headOperation"`
	Digest    string `json:"digest"`
}

func collectRelayIntakeControlReply(ctx context.Context, gate *relayAuthorityGate, command []byte,
	samePeer func() bool) (relayHostAuthorityHead, []byte, error) {
	denied := relayHostAuthorityHead{}
	if gate == nil || gate.runtime == nil || gate.intakeControl == nil || samePeer == nil || !samePeer() ||
		ctx.Err() != nil || len(command) != relayIntakeCommandBytes || command[0] != relayIntakeControlOffer ||
		[32]byte(command[1:33]) == ([32]byte{}) || command[33] > 2 {
		return denied, nil, errRelayHostObservationDenied
	}
	predecessor := relayHostAuthorityHead{Revision: int64(binary.BigEndian.Uint64(command[34:42])),
		Operation: hex.EncodeToString(command[42:74]), Digest: hex.EncodeToString(command[74:106])}
	operation := hex.EncodeToString(command[106:138])
	if !predecessor.valid() || operation == predecessor.Operation || [32]byte(command[106:138]) == ([32]byte{}) {
		return denied, nil, errRelayHostObservationDenied
	}
	binding := gate.runtime.hostBinding(gate.project)
	expected, err := relayHostMAC(gate.secret, "pawtalk-relay-intake-control-request-v1", binding.Project, binding.RelayID,
		binding.Generation, binding.RuntimeID, hex.EncodeToString(command[:138]))
	if err != nil || !hmac.Equal(command[138:], expected) {
		return denied, nil, errRelayHostObservationDenied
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
	if observation.head != predecessor || !samePeer() || held.Err() != nil {
		return denied, nil, errRelayHostObservationDenied
	}
	mode := relayIntakeRunning
	if command[33] == 1 || (command[33] == 2 && gate.pausedIngress != nil) {
		mode = relayIntakePaused
	}
	changed := (gate.pausedIngress != nil) != (mode == relayIntakePaused)
	head := predecessor
	if changed {
		head, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
			return gate.writeRelayIntakeMode(ctx, tx, mode, operation, samePeer)
		})
		if err != nil {
			return denied, nil, err
		}
		gate.pausedIngress = nil
		if mode == relayIntakePaused {
			gate.pausedIngress = gate.intakeControl
		}
	}
	if !samePeer() || held.Err() != nil {
		return denied, nil, errRelayHostObservationDenied
	}
	result := relayIntakeResult{Mode: mode, Operation: operation, Changed: changed, Revision: head.Revision,
		HeadID: head.Operation, Digest: head.Digest}
	raw, err := json.Marshal(result)
	if err != nil {
		return denied, nil, err
	}
	return head, raw, nil
}

func (gate *relayAuthorityGate) writeRelayIntakeMode(ctx context.Context, tx *sql.Tx, mode, operation string, samePeer func() bool) error {
	if !samePeer() || ctx.Err() != nil {
		return errRelayHostObservationDenied
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS main.relay_intake_mode (
		id INTEGER PRIMARY KEY CHECK(id=1),
		relay_id TEXT NOT NULL CHECK(length(relay_id)=64),
		generation_id TEXT NOT NULL CHECK(length(generation_id)=64),
		mode TEXT NOT NULL CHECK(mode IN ('running','paused-ingress')),
		operation TEXT NOT NULL CHECK(length(operation)=64)
	) STRICT`); err != nil {
		return err
	}
	if err := verifyRelayWriteBoundary(ctx, tx, []string{relayIntakeModeTable, "relay_server_authority"}, true); err != nil {
		return err
	}
	scope := gate.authority.scope
	result, err := tx.ExecContext(ctx, `INSERT INTO main.relay_intake_mode(id,relay_id,generation_id,mode,operation)
		VALUES(1,?,?,?,?) ON CONFLICT(id) DO UPDATE SET mode=excluded.mode,operation=excluded.operation
		WHERE relay_intake_mode.relay_id=excluded.relay_id AND relay_intake_mode.generation_id=excluded.generation_id`,
		scope.RelayID, scope.GenerationID, mode, operation)
	if err != nil {
		return err
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		return errRelayHostObservationDenied
	}
	return nil
}

func relayIntakeControlReplyMAC(secret [32]byte, binding relayHostBinding, head relayHostAuthorityHead, command, digest []byte) ([]byte, error) {
	return relayHostMAC(secret, "pawtalk-relay-intake-control-reply-v1", binding.Project, binding.RelayID,
		binding.Generation, binding.RuntimeID, strconv.FormatInt(head.Revision, 10), head.Operation, head.Digest,
		hex.EncodeToString(command), hex.EncodeToString(digest))
}
