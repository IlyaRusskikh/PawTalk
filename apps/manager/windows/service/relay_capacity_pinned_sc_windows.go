//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

// This is an authenticated observation from one pinned Server process, not
// Host authority. Consumers must compare its S and C against protected Host
// records and recheck the session immediately before a durable transition.
type windowsRelayCapacityPopulatedSnapshot struct {
	sequence  uint64
	seenAt    time.Time
	f         windowsRelaySchemaObservation
	s         map[string]string
	cRevision string
	cDigest   string
	cCommand  map[string]any
}

func windowsRelayCapacityParsePopulatedSnapshot(raw []byte, binding windowsRelayWorkerBinding,
	sequence uint64, seenAt time.Time) *windowsRelayCapacityPopulatedSnapshot {
	if !validWindowsRelayCapacityObservation(raw, binding) {
		return nil
	}
	var observation struct {
		WireVersion string `json:"wireVersion"`
		Schema      string `json:"schema"`
		F           struct {
			Revision  string `json:"revision"`
			Operation string `json:"operation"`
			Digest    string `json:"digest"`
		} `json:"f"`
		S map[string]string `json:"s"`
		C struct {
			CommandRevision string          `json:"commandRevision"`
			CommandDigest   string          `json:"commandDigest"`
			Command         json.RawMessage `json:"command"`
		} `json:"c"`
	}
	if json.Unmarshal(raw, &observation) != nil ||
		(observation.WireVersion != "2" && observation.WireVersion != "3") ||
		observation.Schema != "POPULATED" || len(observation.S) != 8 ||
		!validWindowsRelayCapacityDecimal(observation.F.Revision) ||
		!windowsRelayCapacityRecordHex(observation.F.Operation, false) ||
		!windowsRelayCapacityRecordHex(observation.F.Digest, false) ||
		!validWindowsRelayCapacityDecimal(observation.C.CommandRevision) ||
		!windowsRelayCapacityRecordHex(observation.C.CommandDigest, false) {
		return nil
	}
	var command map[string]any
	if json.Unmarshal(observation.C.Command, &command) != nil {
		return nil
	}
	canonical, err := windowsRelayCapacityCommandBytes(command)
	digest, digestErr := windowsRelayCapacityCommandDigest(command)
	if err != nil || digestErr != nil || !bytes.Equal(canonical, observation.C.Command) ||
		digest != observation.C.CommandDigest ||
		windowsRelayCapacityRecordString(command, "commandRevision") != observation.C.CommandRevision {
		return nil
	}
	for _, name := range []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration",
		"capacityRevision", "policyDigest"} {
		if observation.S[name] != windowsRelayCapacityRecordString(command, name) {
			return nil
		}
	}
	if observation.S["schemaVersion"] != "1" ||
		!windowsRelayCapacityRecordHex(observation.S["capacityHeadDigest"], false) {
		return nil
	}
	return &windowsRelayCapacityPopulatedSnapshot{sequence: sequence, seenAt: seenAt,
		f: windowsRelaySchemaObservation{state: "POPULATED", revision: observation.F.Revision,
			operation: observation.F.Operation, digest: observation.F.Digest},
		s: observation.S, cRevision: observation.C.CommandRevision,
		cDigest: observation.C.CommandDigest, cCommand: command}
}

func (snapshot *windowsRelayCapacityPopulatedSnapshot) matchesCommand(command map[string]any,
	revision, digest string) bool {
	return snapshot.matchesStoredCommand(command, revision, digest) &&
		snapshot.f.digest == windowsRelayCapacityRecordString(command, "hostAuthorityHead")
}

// A predecessor C can reference an earlier F. This comparison establishes
// only the exact stored S/C, not that the earlier F is an authorized ancestor.
func (snapshot *windowsRelayCapacityPopulatedSnapshot) matchesStoredCommand(command map[string]any,
	revision, digest string) bool {
	if snapshot == nil || snapshot.cRevision != revision || snapshot.cDigest != digest ||
		!windowsRelayCapacitySameCommand(snapshot.cCommand, command) {
		return false
	}
	return snapshot.s["hostAuthorityID"] == windowsRelayCapacityRecordString(command, "hostAuthorityID") &&
		snapshot.s["authorityEpoch"] == windowsRelayCapacityRecordString(command, "authorityEpoch") &&
		snapshot.s["relayID"] == windowsRelayCapacityRecordString(command, "relayID") &&
		snapshot.s["relayGeneration"] == windowsRelayCapacityRecordString(command, "relayGeneration") &&
		snapshot.s["policyDigest"] == windowsRelayCapacityRecordString(command, "policyDigest") &&
		snapshot.s["capacityRevision"] == windowsRelayCapacityRecordString(command, "capacityRevision")
}

type windowsRelayFreshPopulatedObservation struct {
	active   *windowsRelayPinnedCommunitySession
	snapshot *windowsRelayCapacityPopulatedSnapshot
}

// A previously cached observation is never fresh enough to begin an
// authorization attempt. The next signed response must come from this exact
// live native Community process after this call starts.
func (owner *windowsRelayResidentOwner) awaitFreshPopulatedCapacityObservation(ctx context.Context,
	expected windowsRelayWorkerBinding) (windowsRelayFreshPopulatedObservation, error) {
	return owner.awaitFreshPopulatedCapacityObservationMode(ctx, expected, false)
}

// Before P2, the signed C still names the retired process. Its exact old
// command is checked against the protected RESTART_CLOSED chain after this
// fresh process-bound observation has been captured.
func (owner *windowsRelayResidentOwner) awaitFreshSuccessorPredecessorObservation(ctx context.Context,
	expected windowsRelayWorkerBinding) (windowsRelayFreshPopulatedObservation, error) {
	return owner.awaitFreshPopulatedCapacityObservationMode(ctx, expected, true)
}

func (owner *windowsRelayResidentOwner) awaitFreshPopulatedCapacityObservationMode(ctx context.Context,
	expected windowsRelayWorkerBinding, predecessor bool) (windowsRelayFreshPopulatedObservation, error) {
	denied := windowsRelayFreshPopulatedObservation{}
	if owner == nil || ctx == nil || ctx.Err() != nil {
		return denied, errWindowsRelayCapacityPinnedActivation
	}
	owner.mu.Lock()
	active := owner.community
	available := !owner.closing && active != nil && active.session != nil && active.plan.native &&
		active.plan.binding == expected && active.live()
	owner.mu.Unlock()
	if !available {
		return denied, errWindowsRelayCapacityPinnedActivation
	}
	session := active.session
	session.mu.Lock()
	startSequence := session.capacitySequence
	startedAt := time.Now()
	changed := session.capacityChanged
	session.mu.Unlock()
	for changed != nil && ctx.Err() == nil && active.live() {
		select {
		case <-ctx.Done():
			return denied, errWindowsRelayCapacityPinnedActivation
		case <-changed:
		}
		session.mu.Lock()
		sequence, seenAt := session.capacitySequence, session.capacitySeenAt
		changed = session.capacityChanged
		snapshot := session.populatedSnapshot.Load()
		session.mu.Unlock()
		if sequence <= startSequence || seenAt.Before(startedAt) {
			continue
		}
		owner.mu.Lock()
		stillCurrent := !owner.closing && owner.community == active
		owner.mu.Unlock()
		commandRuntime := ""
		if snapshot != nil {
			commandRuntime = windowsRelayCapacityRecordString(snapshot.cCommand, "runtimeInstanceID")
		}
		if snapshot == nil || snapshot.sequence != sequence || snapshot.seenAt != seenAt ||
			!windowsRelayLaunchHex(commandRuntime, 64) ||
			(!predecessor && commandRuntime != session.runtimeID) ||
			!stillCurrent || !active.live() || time.Since(seenAt) > 5*time.Second || ctx.Err() != nil {
			return denied, errWindowsRelayCapacityPinnedActivation
		}
		return windowsRelayFreshPopulatedObservation{active, snapshot}, nil
	}
	return denied, errWindowsRelayCapacityPinnedActivation
}

// Recheck an already captured observation while operation.lock is held. It
// never waits for IPC, and it rejects a later response or replacement process.
func (owner *windowsRelayResidentOwner) currentPopulatedObservationMatches(
	proof windowsRelayFreshPopulatedObservation, command map[string]any,
	revision, digest string) bool {
	if owner == nil || proof.active == nil || proof.active.session == nil || proof.snapshot == nil ||
		!proof.active.plan.native || !proof.active.live() ||
		windowsRelayCapacityRecordString(command, "runtimeInstanceID") != proof.active.session.runtimeID ||
		windowsRelayCapacityRecordString(command, "relayID") != proof.active.plan.binding.RelayID ||
		windowsRelayCapacityRecordString(command, "relayGeneration") != proof.active.plan.binding.Generation ||
		time.Since(proof.snapshot.seenAt) > 5*time.Second || time.Now().Before(proof.snapshot.seenAt) ||
		owner.communityCurrent.Load() != proof.active ||
		proof.active.session.populatedSnapshot.Load() != proof.snapshot {
		return false
	}
	return proof.snapshot.matchesCommand(command, revision, digest)
}
