package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"
)

const relayDenyPolicyTransition = "deny-policy-transition"

type relayDenyPolicyChange struct {
	ProfileID        string `json:"profileId"`
	ExpectedRevision int64  `json:"expectedRevision"`
	Banned           bool   `json:"banned"`
	ChangedAtMS      int64  `json:"changedAtMs"`
}

func (change *relayDenyPolicyChange) fields() ([]string, error) {
	if change == nil {
		return []string{"unchanged"}, nil
	}
	if !validHexID(change.ProfileID, 64) || change.ExpectedRevision < 0 ||
		change.ExpectedRevision >= relayHostSafeInteger || change.ChangedAtMS <= 0 ||
		change.ChangedAtMS > relayHostSafeInteger {
		return nil, errRelayDenyPolicyWire
	}
	action := "lift"
	if change.Banned {
		action = "ban"
	}
	return []string{"moderate", change.ProfileID, strconv.FormatInt(change.ExpectedRevision, 10),
		action, strconv.FormatInt(change.ChangedAtMS, 10)}, nil
}

type relayDenyPolicyTransitionRequest struct {
	relayDenyPolicyRequest
	Action       string                 `json:"action"`
	Predecessor  relayHostAuthorityHead `json:"predecessor"`
	Successor    relayHostAuthorityHead `json:"successor"`
	PolicyDigest string                 `json:"policyDigest"`
	Change       *relayDenyPolicyChange `json:"change"`
}

// A response only attests that the exact Host step completed. After an
// ambiguous finalize, callers must query fresh capability at the successor;
// a clean Manager does not accept a second finalize as an idempotent retry.
func queryRelayDenyPolicyTransition(ctx context.Context, binding relayHostBinding, action string,
	predecessor, successor relayHostAuthorityHead, policyDigest string, change *relayDenyPolicyChange,
	secret [32]byte, clock func() time.Time, exchange exchangeRelayDenyPolicy,
) error {
	if !binding.valid() || (action != relayHostPrepare && action != relayHostFinalize) ||
		!predecessor.valid() || !successor.valid() || successor.Revision != predecessor.Revision+1 ||
		successor.Operation == predecessor.Operation || !validHexID(policyDigest, 64) ||
		secret == [32]byte{} || clock == nil || exchange == nil || ctx.Err() != nil {
		return errRelayDenyPolicyWire
	}
	changeFields, err := change.fields()
	if err != nil {
		return err
	}
	request, err := newRelayDenyPolicyRequest(binding, clock)
	if err != nil {
		return err
	}
	fields := append(request.fields(), policyDigest, action)
	fields = appendRelayDenyHead(fields, predecessor)
	fields = appendRelayDenyHead(fields, successor)
	fields = append(fields, changeFields...)
	mac, err := relayDenyPolicyMAC(secret, relayDenyPolicyTransition, "request", fields)
	if err != nil {
		return err
	}
	request.MAC = hex.EncodeToString(mac)
	body := relayDenyPolicyTransitionRequest{relayDenyPolicyRequest: request, Action: action,
		Predecessor: predecessor, Successor: successor, PolicyDigest: policyDigest, Change: change}
	reply, err := callRelayDenyPolicy(ctx, request, relayDenyPolicyTransition, body, clock, exchange)
	if err != nil {
		return err
	}
	object, err := decodeRelayDenyPolicyObject(reply, "version", "status", "mac")
	if err != nil || !bytes.Equal(object["version"], []byte("1")) {
		return errRelayDenyPolicyWire
	}
	var status string
	if json.Unmarshal(object["status"], &status) != nil ||
		(action == relayHostPrepare && status != "prepared") ||
		(action == relayHostFinalize && status != "finalized") {
		return errRelayDenyPolicyWire
	}
	if err := verifyRelayDenyPolicyMAC(secret, relayDenyPolicyTransition, append(fields, status), object["mac"]); err != nil {
		return err
	}
	if !request.current(ctx, clock) {
		return errRelayDenyPolicyWire
	}
	return nil
}

func (gate *relayAuthorityGate) nextDenyPolicyDigest(ctx context.Context,
	predecessor relayHostAuthorityHead, change *relayDenyPolicyChange) (string, error) {
	if gate == nil || gate.denyPolicy == nil || !predecessor.valid() {
		return "", errRelayDenyPolicyWire
	}
	if _, err := change.fields(); err != nil {
		return "", err
	}
	var next string
	err := gate.authorityTransaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		current, err := gate.authority.current(ctx, tx)
		if err != nil || current != predecessor {
			return errRelayServerAuthorityMismatch
		}
		rows, digest, err := readRelayDenyPolicyRows(ctx, tx, gate.authority.maxRows)
		if err != nil {
			return err
		}
		if change == nil {
			next = digest
			return nil
		}
		index := 0
		for index < len(rows) && rows[index].ProfileID < change.ProfileID {
			index++
		}
		old := relayDenyPolicyRow{}
		if index < len(rows) && rows[index].ProfileID == change.ProfileID {
			old = rows[index]
		}
		if old.Revision != change.ExpectedRevision || change.ChangedAtMS < old.ChangedAtMS {
			return errRelayDenyPolicyWire
		}
		if old.Banned == change.Banned {
			// The existing mutation returns its unchanged sentinel during
			// speculative planning. No Host transition is sent for a no-op.
			next = digest
			return nil
		}
		updated := relayDenyPolicyRow{ProfileID: change.ProfileID, Banned: change.Banned,
			Revision: change.ExpectedRevision + 1, ChangedAtMS: change.ChangedAtMS}
		if old.Revision == 0 {
			rows = append(rows, relayDenyPolicyRow{})
			copy(rows[index+1:], rows[index:])
			rows[index] = updated
		} else {
			rows[index] = updated
		}
		next, err = relayDenyPolicyRowsDigest(rows, gate.authority.maxRows)
		return err
	})
	return next, err
}
