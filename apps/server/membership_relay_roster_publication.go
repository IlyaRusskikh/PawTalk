package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

var errRelayRosterPublicationUnchanged = errors.New("Relay roster publication did not change authority")

type relayRosterPublicationPolicy struct {
	maxWindow         time.Duration
	maxStoredProfiles int
}

func (policy relayRosterPublicationPolicy) valid(maxRows int) bool {
	return policy.maxWindow.Milliseconds() > 0 && policy.maxStoredProfiles > 0 && policy.maxStoredProfiles <= maxRows
}

type relayRosterPublicationResult struct {
	Decision   relayRosterDecision `json:"decision"`
	RosterHead string              `json:"rosterHead,omitempty"`
}

type relayRosterPublisher struct {
	gate   *relayAuthorityGate
	policy relayRosterPublicationPolicy
}

// Canonical JSON fixes member names, ordering and representation, recursively
// rejecting duplicate, missing or unknown members inside any roster object.
func readRelayRosterPublicationProof(raw []byte) (relayRosterProof, error) {
	var proof relayRosterProof
	if len(raw) == 0 || len(raw) > relayRosterProofLimit || json.Unmarshal(raw, &proof) != nil {
		return relayRosterProof{}, errRelayRosterDenied
	}
	encoded, err := json.Marshal(proof)
	if err != nil || !bytes.Equal(encoded, raw) {
		return relayRosterProof{}, errRelayRosterDenied
	}
	return proof, nil
}

func relayRosterPublicationFrame(scope relaypolicy.FriendCodeScope, grantID, rosterHead string, binding [32]byte) ([]byte, error) {
	return signatureFrame("pawtalk-relay-roster-publication-v1", scope.RelayID, scope.GenerationID,
		grantID, rosterHead, hex.EncodeToString(binding[:]))
}

// Publication is authorized by a current grant and proof of possession by
// the candidate roster writer on this connection. It precedes the normal
// session challenge, which already requires the published roster. Nothing
// about the claimed grant or device is inferred from transport admission.
func (publisher relayRosterPublisher) publish(ctx context.Context, binding [32]byte, grantID string, proof relayRosterProof,
	signature string, send func(context.Context, relayRosterPublicationResult) error) error {
	gate := publisher.gate
	if gate == nil || gate.runtime == nil || gate.clock == nil || gate.observe == nil || gate.transition == nil ||
		!publisher.policy.valid(gate.authority.maxRows) || binding == [32]byte{} || send == nil ||
		len(grantID) == 0 || len(grantID) > 128 || len(signature) != 86 {
		return errRelayRosterDenied
	}
	// Freeze the signed input for both the planned and committed mutation.
	proof.Record.Devices = slices.Clone(proof.Record.Devices)
	candidate, err := verifyRelayRoster(proof)
	if err != nil {
		return errRelayRosterDenied
	}
	scope := gate.authority.scope
	frame, err := relayRosterPublicationFrame(scope, grantID, candidate.head, binding)
	if err != nil {
		return errRelayRosterDenied
	}
	writer, err := decodeFixed(candidate.proof.Approval.WriterKey, ed25519.PublicKeySize)
	if err != nil {
		return errRelayRosterDenied
	}
	decoded, err := decodeFixed(signature, ed25519.SignatureSize)
	if err != nil || !ed25519.Verify(writer, frame, decoded) {
		return errRelayRosterDenied
	}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	operation, err := randomHex(32)
	if err != nil {
		return err
	}
	var result relayRosterPublicationResult
	var deadline int64
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		now := gate.clock()
		grantExpiry, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), candidate.profileID, grantID)
		if err != nil {
			return errRelayRosterDenied
		}
		known, err := loadRelayRoster(ctx, tx, scope, candidate.profileID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		deadline = grantExpiry
		result = relayRosterPublicationResult{Decision: relayRosterQuarantined}
		if known.quarantined {
			return errRelayRosterPublicationUnchanged
		}
		decision, err := observeRelayRoster(ctx, tx, scope, candidate.profileID, now, publisher.policy.maxWindow,
			publisher.policy.maxStoredProfiles, candidate.proof,
			func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
				return nil // The exact grant was checked in this writer snapshot above.
			})
		if err != nil {
			return err
		}
		result.Decision = decision
		if decision == relayRosterQuarantined {
			return nil
		}
		result.RosterHead = candidate.head
		deadline = min(deadline, candidate.proof.Record.ExpiresMS)
		if decision == relayRosterUnchanged {
			return errRelayRosterPublicationUnchanged
		}
		return nil
	})
	if err != nil && !errors.Is(err, errRelayRosterPublicationUnchanged) {
		return err
	}
	remaining := time.UnixMilli(deadline).Sub(gate.clock())
	if remaining <= 0 {
		return errRelayRosterDenied
	}
	handoff, cancel := context.WithTimeout(held, remaining)
	defer cancel()
	if err := handoff.Err(); err != nil {
		return err
	}
	return send(handoff, result)
}
