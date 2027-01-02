//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"golang.org/x/sys/windows"
	"pawtalk/manager-host/relayfloor"
)

var errWindowsRelayProtocolMigrationDrive = errors.New("stopped Windows Relay protocol migration was rejected")

// The verifier must read the exact Server authority projection from the
// already-pinned stopped room. A worker commit receipt cannot replace it:
// after Host F advances, the selected SQLite might have been restored.
type windowsRelayMigrationVerifyHead func(context.Context, windowsRelayQualifiedInstalledPlan,
	*windowsRelayInstalledStartPins, func() error, windowsRelayMigrationKind,
	windowsRelayAuthorityHead) error

func windowsRelayMigrationTarget(kind windowsRelayMigrationKind) (int, int, bool) {
	switch kind {
	case windowsRelayPreacceptMigration:
		return 3, 4, true
	case windowsRelayDecisionMigration:
		return 4, 5, true
	case windowsRelaySuccessorPrekeyMigration:
		return 5, 6, true
	case windowsRelayF7LeaseMarkerMigration:
		return 7, 8, true
	default:
		return 0, 0, false
	}
}

func windowsRelayMigrationFloorHead(head windowsRelayAuthorityHead) relayfloor.Head {
	return relayfloor.Head{Revision: head.Revision, Operation: head.Operation, Digest: head.Digest}
}

func windowsRelayMigrationAuthorityHead(head relayfloor.Head) windowsRelayAuthorityHead {
	return windowsRelayAuthorityHead{Revision: head.Revision, Operation: head.Operation, Digest: head.Digest}
}

func windowsRelayMigrationPolicyHead(head windowsRelayAuthorityHead) windowsRelayDenyTransitionHead {
	return windowsRelayDenyTransitionHead{Revision: head.Revision, Operation: head.Operation, Digest: head.Digest}
}

func windowsRelayMigrationHostOperation(marker windowsRelayProtocolMigrationMarker, phase string) (string, error) {
	if !marker.valid() || (phase != "prepare" && phase != "advance") {
		return "", errWindowsRelayProtocolMigrationDrive
	}
	frame, err := windowsRelayHostFrame("pawtalk/windows/relay-protocol-migration-operation/v1",
		append(marker.fields(), phase))
	if err != nil {
		return "", errWindowsRelayProtocolMigrationDrive
	}
	digest := sha256.Sum256(frame)
	return hex.EncodeToString(digest[:16]), nil
}

func windowsRelayMigrationExpectedRawHash(snapshot windowsRelayFloorSnapshot,
	operation string, command relayfloor.Command) ([32]byte, error) {
	if len(snapshot.records) == 0 || !windowsRelayFloorOperation.MatchString(operation) {
		return [32]byte{}, errWindowsRelayProtocolMigrationDrive
	}
	last := snapshot.records[len(snapshot.records)-1]
	if last.Phase == "INTENT" {
		if last.Operation != operation || last.Command == nil || *last.Command != command ||
			len(last.BeforeRaw) == 0 {
			return [32]byte{}, errWindowsRelayProtocolMigrationDrive
		}
		return sha256.Sum256(last.BeforeRaw), nil
	}
	if last.Phase == "APPLIED" && last.Operation == operation {
		if len(snapshot.records) < 2 {
			return [32]byte{}, errWindowsRelayProtocolMigrationDrive
		}
		intent := snapshot.records[len(snapshot.records)-2]
		if intent.Phase != "INTENT" || intent.Operation != operation || intent.Command == nil ||
			*intent.Command != command || len(intent.BeforeRaw) == 0 {
			return [32]byte{}, errWindowsRelayProtocolMigrationDrive
		}
		return sha256.Sum256(intent.BeforeRaw), nil
	}
	if snapshot.state != windowsRelayFloorClean {
		return [32]byte{}, errWindowsRelayProtocolMigrationDrive
	}
	return sha256.Sum256(snapshot.raw), nil
}

func windowsRelayMigrationPolicyPending(marker windowsRelayProtocolMigrationMarker) map[string]any {
	return map[string]any{"generation": marker.Generation,
		"head":         windowsRelayDenyPolicyHeadMap(windowsRelayMigrationPolicyHead(marker.Successor)),
		"policyDigest": marker.PolicyDigest, "change": nil}
}

func windowsRelayMigrationSamePolicyPending(actual any, marker windowsRelayProtocolMigrationMarker) bool {
	request := windowsRelayDenyTransitionRequest{Generation: marker.Generation,
		Successor: windowsRelayMigrationPolicyHead(marker.Successor), PolicyDigest: marker.PolicyDigest}
	return windowsRelayDenyTransitionSamePending(actual, request)
}

// The caller must retain a stopped SCM fence and all exact installed file
// pins. It owns the Host operation lock for the entire call. Neither a
// successful worker exit nor a policy write alone opens the Relay.
func driveWindowsRelayProtocolMigrationHeld(ctx context.Context, root string,
	lease *windowsRelayHostOperationLease, dir *windowsRelayFloorDirectory,
	plan windowsRelayQualifiedInstalledPlan, pins *windowsRelayInstalledStartPins,
	verifyStopped func() error, owner *windows.SID, kind windowsRelayMigrationKind,
	verifyHead windowsRelayMigrationVerifyHead) (windowsRelayAuthorityHead, error) {
	var denied windowsRelayAuthorityHead
	source, target, known := windowsRelayMigrationTarget(kind)
	if !known || ctx == nil || ctx.Err() != nil || lease == nil || lease.file == 0 ||
		dir == nil || !dir.writable || verifyStopped == nil || verifyStopped() != nil ||
		pins == nil || owner == nil || !owner.IsValid() || !plan.native ||
		!strings.EqualFold(root, plan.root) || verifyHead == nil {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	key, err := readWindowsRelayFloorHostKey(dir, root)
	if err != nil {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	defer clear(key[:])
	snapshot, err := dir.readVerifiedSnapshot(key)
	if err != nil {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	snapshotDigest := sha256.Sum256(snapshot.raw)
	if hex.EncodeToString(snapshotDigest[:]) != plan.floorSHA256 {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	floor, err := relayfloor.Decode(snapshot.raw)
	if err != nil || floor.Schema != 2 || floor.Project != plan.binding.Project ||
		floor.Authority.RelayID != plan.binding.RelayID ||
		floor.Authority.Generation != plan.binding.Generation ||
		(floor.MinimumProtocol != source && floor.MinimumProtocol != target) ||
		floor.Authority.Quarantined != nil || floor.Authority.Reset != nil ||
		floor.Authority.GenesisAvailable != nil {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	policy, err := readWindowsRelayDenyPolicyDocument(lease, floor.Project,
		floor.Authority.RelayID, floor.Authority.Generation)
	if err != nil {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	defer clear(policy.key[:])
	rows, digest, err := policy.projectedRows(nil)
	if err != nil {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	marker, err := readWindowsRelayProtocolMigrationMarkerHeld(lease, kind, key)
	if err != nil {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	if kind == windowsRelayF7LeaseMarkerMigration && floor.MinimumProtocol == source &&
		verifyWindowsRelayProtocolMigrationEvidenceForTransitionHeld(lease, dir, root,
			snapshot, floor, marker != nil) != nil {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	if marker == nil {
		if floor.MinimumProtocol != source || floor.Authority.Pending != nil ||
			snapshot.state != windowsRelayFloorClean || policy.state["pending"] != nil ||
			!windowsRelayMigrationPolicyMatches(policy.state["head"],
				windowsRelayMigrationAuthorityHead(floor.Authority.Committed)) {
			return denied, errWindowsRelayProtocolMigrationDrive
		}
		var seed [32]byte
		if _, err := rand.Read(seed[:]); err != nil || seed == [32]byte{} {
			return denied, errWindowsRelayProtocolMigrationDrive
		}
		operation := hex.EncodeToString(seed[:])
		prior := windowsRelayMigrationAuthorityHead(floor.Authority.Committed)
		successor, err := runWindowsRelayStoppedMigrationWorker(ctx, plan, pins,
			verifyStopped, kind, false, prior, nil, operation)
		if err != nil || verifyStopped() != nil || ctx.Err() != nil {
			return denied, errWindowsRelayProtocolMigrationDrive
		}
		candidate := windowsRelayProtocolMigrationMarker{Schema: 1, Kind: kind,
			Project: floor.Project, RelayID: floor.Authority.RelayID,
			Generation:  floor.Authority.Generation,
			ImageSHA256: hex.EncodeToString(plan.imageSHA256[:]),
			Predecessor: prior, Successor: successor, PolicyDigest: digest}
		if kind == windowsRelayF7LeaseMarkerMigration {
			budget := windowsFriendDecisionF7MigrationBudget()
			candidate.F7Budget = &budget
		}
		if !candidate.valid() || saveWindowsRelayProtocolMigrationMarkerHeld(lease, candidate, key) != nil {
			return denied, errWindowsRelayProtocolMigrationDrive
		}
		marker = &candidate
	}
	if marker.Project != floor.Project || marker.RelayID != floor.Authority.RelayID ||
		marker.Generation != floor.Authority.Generation ||
		marker.ImageSHA256 != hex.EncodeToString(plan.imageSHA256[:]) ||
		marker.PolicyDigest != digest || verifyStopped() != nil {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	prior, successor := windowsRelayMigrationFloorHead(marker.Predecessor),
		windowsRelayMigrationFloorHead(marker.Successor)
	if floor.MinimumProtocol == target {
		if floor.Authority.Committed != successor || floor.Authority.Pending != nil {
			return denied, errWindowsRelayProtocolMigrationDrive
		}
		if snapshot.state != windowsRelayFloorClean {
			advance := relayfloor.Command{Kind: relayfloor.AdvanceProtocol, Project: floor.Project,
				RelayID: marker.RelayID, Generation: marker.Generation, Head: prior,
				Successor: successor, TargetProtocol: target}
			if windowsRelayMigrationApplyHost(ctx, root, lease, dir, snapshot, *marker,
				"advance", advance, verifyStopped) != nil {
				return denied, errWindowsRelayProtocolMigrationDrive
			}
		}
		if verifyStopped() != nil || ctx.Err() != nil ||
			verifyHead(ctx, plan, pins, verifyStopped, kind, marker.Successor) != nil ||
			verifyStopped() != nil || ctx.Err() != nil ||
			!windowsRelayMigrationPolicyReconcile(lease, &policy, rows, *marker, owner) {
			return denied, errWindowsRelayProtocolMigrationDrive
		}
		if kind == windowsRelayF7LeaseMarkerMigration &&
			verifyWindowsRelayF7CompletedMigrationEvidenceHeld(lease, dir, root, key) != nil {
			return denied, errWindowsRelayProtocolMigrationDrive
		}
		return marker.Successor, nil
	}
	if floor.Authority.Committed != prior || verifyStopped() != nil || ctx.Err() != nil ||
		(floor.Authority.Pending != nil && *floor.Authority.Pending != successor) ||
		!windowsRelayMigrationPolicyPrepare(lease, &policy, *marker, owner) {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	prepare := relayfloor.Command{Kind: relayfloor.Prepare, Project: floor.Project,
		RelayID: marker.RelayID, Generation: marker.Generation, Head: prior, Successor: successor}
	if floor.Authority.Pending == nil || snapshot.state != windowsRelayFloorClean {
		if windowsRelayMigrationApplyHost(ctx, root, lease, dir, snapshot, *marker,
			"prepare", prepare, verifyStopped) != nil {
			return denied, errWindowsRelayProtocolMigrationDrive
		}
	}
	snapshot, err = dir.readVerifiedSnapshot(key)
	if err != nil {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	floor, err = relayfloor.Decode(snapshot.raw)
	if err != nil || floor.MinimumProtocol != source || floor.Authority.Committed != prior ||
		floor.Authority.Pending == nil || *floor.Authority.Pending != successor ||
		verifyStopped() != nil || ctx.Err() != nil {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	if committed, err := runWindowsRelayStoppedMigrationWorker(ctx, plan, pins,
		verifyStopped, kind, true, marker.Predecessor, &marker.Successor,
		marker.Successor.Operation); err != nil || committed != marker.Successor {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	advance := relayfloor.Command{Kind: relayfloor.AdvanceProtocol, Project: floor.Project,
		RelayID: marker.RelayID, Generation: marker.Generation, Head: prior,
		Successor: successor, TargetProtocol: target}
	if windowsRelayMigrationApplyHost(ctx, root, lease, dir, snapshot, *marker,
		"advance", advance, verifyStopped) != nil ||
		verifyHead(ctx, plan, pins, verifyStopped, kind, marker.Successor) != nil ||
		verifyStopped() != nil || ctx.Err() != nil ||
		!windowsRelayMigrationPolicyReconcile(lease, &policy, rows, *marker, owner) {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	if kind == windowsRelayF7LeaseMarkerMigration &&
		verifyWindowsRelayF7CompletedMigrationEvidenceHeld(lease, dir, root, key) != nil {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	return marker.Successor, nil
}

func verifyWindowsRelayF7CompletedMigrationEvidenceHeld(lease *windowsRelayHostOperationLease,
	dir *windowsRelayFloorDirectory, root string, key [32]byte) error {
	snapshot, err := dir.readVerifiedSnapshot(key)
	if err != nil {
		return errWindowsRelayProtocolMigrationDrive
	}
	floor, err := relayfloor.Decode(snapshot.raw)
	if err != nil || floor.MinimumProtocol != 8 ||
		verifyWindowsRelayProtocolMigrationEvidenceHeld(lease, dir, root, snapshot, floor) != nil {
		return errWindowsRelayProtocolMigrationDrive
	}
	return nil
}

func windowsRelayMigrationPolicyMatches(value any, head windowsRelayAuthorityHead) bool {
	actual, ok := windowsRelayDenyPolicyHead(value)
	return ok && actual == windowsRelayMigrationPolicyHead(head)
}

func windowsRelayMigrationPolicyPrepare(lease *windowsRelayHostOperationLease,
	policy *windowsRelayDenyPolicyDocument, marker windowsRelayProtocolMigrationMarker,
	owner *windows.SID) bool {
	if policy == nil || !windowsRelayMigrationPolicyMatches(policy.state["head"], marker.Predecessor) {
		return false
	}
	if pending := policy.state["pending"]; pending != nil {
		return windowsRelayMigrationSamePolicyPending(pending, marker)
	}
	policy.state["pending"] = windowsRelayMigrationPolicyPending(marker)
	return policy.save(lease, owner) == nil
}

func windowsRelayMigrationPolicyReconcile(lease *windowsRelayHostOperationLease,
	policy *windowsRelayDenyPolicyDocument, rows []any,
	marker windowsRelayProtocolMigrationMarker, owner *windows.SID) bool {
	if policy == nil {
		return false
	}
	if windowsRelayMigrationPolicyMatches(policy.state["head"], marker.Successor) &&
		policy.state["pending"] == nil {
		return true
	}
	if !windowsRelayMigrationPolicyMatches(policy.state["head"], marker.Predecessor) ||
		!windowsRelayMigrationSamePolicyPending(policy.state["pending"], marker) {
		return false
	}
	policy.state["head"] = windowsRelayDenyPolicyHeadMap(windowsRelayMigrationPolicyHead(marker.Successor))
	policy.state["rows"] = rows
	policy.state["pending"] = nil
	return policy.save(lease, owner) == nil
}

func windowsRelayMigrationApplyHost(ctx context.Context, root string,
	lease *windowsRelayHostOperationLease, dir *windowsRelayFloorDirectory,
	snapshot windowsRelayFloorSnapshot, marker windowsRelayProtocolMigrationMarker,
	phase string, command relayfloor.Command, verifyStopped func() error) error {
	operation, err := windowsRelayMigrationHostOperation(marker, phase)
	if err != nil || ctx.Err() != nil || verifyStopped() != nil {
		return errWindowsRelayProtocolMigrationDrive
	}
	expected, err := windowsRelayMigrationExpectedRawHash(snapshot, operation, command)
	if err != nil {
		return errWindowsRelayProtocolMigrationDrive
	}
	if dir.applyHostLifecycleHeld(lease, root, operation, command, expected,
		func() (func(), error) {
			if ctx.Err() != nil || verifyStopped() != nil {
				return nil, errWindowsRelayProtocolMigrationDrive
			}
			return func() {}, nil
		}) != nil {
		return errWindowsRelayProtocolMigrationDrive
	}
	return nil
}
