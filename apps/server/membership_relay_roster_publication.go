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

const relayRosterPublicationAncestorLimit = relayRosterHistoryLimit - 1
const relayRosterAncestryRequired relayRosterDecision = "ancestry-required"

func relayRosterPublicationBodyLimit(ancestorCount int) int64 {
	const singleLimit = relayRosterProofLimit + 512
	if ancestorCount == 0 {
		return singleLimit
	}
	return int64(singleLimit + ancestorCount*(relayRosterProofLimit+1) + 3)
}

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
	Revision   int64               `json:"revision,omitempty"`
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

// A retried batch can overlap the exact retained history. No supplied prefix
// can stand in for the generation's own anchor or replace a competing head.
func relayRosterPublicationSuffix(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	known storedRelayRoster, candidate verifiedRelayRoster, ancestors []verifiedRelayRoster) ([]verifiedRelayRoster, error) {
	first := ancestors[0]
	anchorRevision, anchorHead := first.proof.Record.Revision-1, first.proof.Record.Predecessor
	advance := known.proof.Record.Revision - anchorRevision
	if anchorRevision < 1 || advance < 0 || advance > int64(len(ancestors))+1 {
		return nil, errRelayRosterDenied
	}
	if advance == 0 {
		present, err := relayStrictRouteTablePresent(ctx, tx, relayRosterHistoryTable)
		if err != nil {
			return nil, err
		}
		if !present || !relayRosterFollows(known.verifiedRelayRoster, first) {
			return nil, errRelayRosterDenied
		}
		return ancestors, nil
	}
	matching := candidate
	if advance <= int64(len(ancestors)) {
		matching = ancestors[advance-1]
	}
	if matching.head != known.head || matching.authority != known.authority {
		return nil, errRelayRosterDenied
	}
	history, err := loadFriendRosterChain(ctx, tx, scope, known, anchorRevision, anchorHead)
	if err != nil {
		return nil, err
	}
	// The retained proof at index zero is the anchor. All remaining stored
	// revisions must be the same supplied prefix.
	for i, proof := range history {
		stored, err := verifyRelayRoster(proof)
		if err != nil || (i == 0 && !relayRosterFollows(stored, first)) ||
			(i > 0 && (stored.head != ancestors[i-1].head || stored.authority != ancestors[i-1].authority)) {
			return nil, errRelayRosterDenied
		}
	}
	return ancestors[min(advance, int64(len(ancestors))):], nil
}

// Publication is authorized by a current grant and proof of possession by
// the candidate roster writer on this connection. It precedes the normal
// session challenge, which already requires the published roster. Nothing
// about the claimed grant or device is inferred from transport admission.
func (publisher relayRosterPublisher) publish(ctx context.Context, binding [32]byte, grantID string, proof relayRosterProof, ancestors []relayRosterProof,
	signature string, send func(context.Context, relayRosterPublicationResult) error) error {
	gate := publisher.gate
	if gate == nil || gate.runtime == nil || gate.clock == nil || gate.observe == nil || gate.transition == nil ||
		!publisher.policy.valid(gate.authority.maxRows) || binding == [32]byte{} || send == nil ||
		len(grantID) == 0 || len(grantID) > 128 || len(signature) != 86 || len(ancestors) > relayRosterPublicationAncestorLimit {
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
	verifiedAncestors := make([]verifiedRelayRoster, len(ancestors))
	next := candidate
	for i := len(ancestors) - 1; i >= 0; i-- {
		previous := ancestors[i]
		previous.Record.Devices = slices.Clone(previous.Record.Devices)
		verified, err := verifyRelayRoster(previous)
		if err != nil || !relayRosterFollows(verified, next) {
			return errRelayRosterDenied
		}
		verifiedAncestors[i] = verified
		next = verified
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
		authorize := func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
			return nil // The exact grant was checked in this writer snapshot above.
		}
		knownRevision, revision := known.proof.Record.Revision, candidate.proof.Record.Revision
		switch {
		case len(verifiedAncestors) != 0:
			suffix, err := relayRosterPublicationSuffix(ctx, tx, scope, known, candidate, verifiedAncestors)
			if err != nil {
				return err
			}
			for _, ancestor := range suffix {
				decision, err := observeRelayRosterWithWindow(ctx, tx, scope, candidate.profileID, now,
					publisher.policy.maxWindow, publisher.policy.maxStoredProfiles, ancestor.proof, true, authorize)
				if err != nil {
					return err
				}
				if decision != relayRosterAccepted {
					return errRelayRosterDenied
				}
			}
		case knownRevision > 0 && revision > knownRevision+1:
			expires := candidate.proof.Record.ExpiresMS
			if expires <= now.UnixMilli() || expires-now.UnixMilli() > publisher.policy.maxWindow.Milliseconds() ||
				(candidate.authority != known.authority && candidate.proof.Approval.AfterRevision <= knownRevision &&
					!transferredRelayRoster(candidate, knownRevision, known.head, known.authority)) {
				return errRelayRosterDenied
			}
			result = relayRosterPublicationResult{Decision: relayRosterAncestryRequired, RosterHead: known.head, Revision: knownRevision}
			deadline = min(grantExpiry, expires)
			return errRelayRosterPublicationUnchanged
		}
		decision, err := observeRelayRoster(ctx, tx, scope, candidate.profileID, now, publisher.policy.maxWindow,
			publisher.policy.maxStoredProfiles, candidate.proof, authorize)
		if err != nil {
			return err
		}
		result.Decision = decision
		if decision == relayRosterQuarantined {
			if len(verifiedAncestors) != 0 {
				return errRelayRosterDenied
			}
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
