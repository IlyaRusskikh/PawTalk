//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"

	"golang.org/x/sys/windows"
	"pawtalk/manager-host/relayfloor"
)

var errWindowsRelayProtectedReset = errors.New("protected Windows Relay reset authority unavailable")

// The caller owns the stopped Server fence and a qualified, durable operator
// consent for this exact scope. This primitive does not authorize an operator
// or launch a worker. It advances the native F witness and protected policy
// under one Host operation lease. An uncertain phase is never interpreted as
// permission to serve Relay traffic.
type windowsRelayProtectedResetScope struct {
	Protocol                                                    int
	Project, RelayID, PreviousGeneration, Generation, RuntimeID string
	PreviousHead, Head                                          windowsRelayDenyTransitionHead
	PolicyDigest, Proposal                                      string
}

func (scope windowsRelayProtectedResetScope) valid() bool {
	return (scope.Protocol == 0 || scope.Protocol == 3 || scope.Protocol == 4 || scope.Protocol == 5 || scope.Protocol == 6) && windowsRelayFloorProject.MatchString(scope.Project) &&
		windowsRelayLaunchHex(scope.RelayID, 64) &&
		windowsRelayLaunchHex(scope.PreviousGeneration, 64) &&
		windowsRelayLaunchHex(scope.Generation, 64) && scope.Generation != scope.PreviousGeneration &&
		windowsRelayLaunchHex(scope.RuntimeID, 32) &&
		scope.PreviousHead.valid() && scope.Head.valid() && scope.Head.Revision == 1 &&
		scope.PreviousHead.Operation != scope.Head.Operation &&
		windowsRelayLaunchHex(scope.PolicyDigest, 64) && windowsRelayLaunchHex(scope.Proposal, 64)
}

func (scope windowsRelayProtectedResetScope) operation(kind relayfloor.Kind) (string, error) {
	// RuntimeID is a per-worker nonce and may change after a crash. The durable
	// Host operation is pinned to the consent and reset head instead.
	fields := []string{scope.Project, scope.RelayID, scope.PreviousGeneration, scope.Generation,
		scope.PolicyDigest, scope.Proposal, string(kind)}
	fields = append(fields, scope.PreviousHead.fields()...)
	fields = append(fields, scope.Head.fields()...)
	domain := "pawtalk/windows/native-relay-protected-reset-operation/v1"
	if scope.Protocol >= 4 && scope.Protocol <= 6 {
		domain = "pawtalk/windows/native-relay-protected-reset-operation/v2"
		fields = append(fields, strconv.Itoa(scope.Protocol))
	}
	frame, err := windowsRelayHostFrame(domain, fields)
	if err != nil {
		return "", errWindowsRelayProtectedReset
	}
	digest := sha256.Sum256(frame)
	return hex.EncodeToString(digest[:]), nil
}

func (scope windowsRelayProtectedResetScope) command(kind relayfloor.Kind) relayfloor.Command {
	return relayfloor.Command{Kind: kind, Project: scope.Project, RelayID: scope.RelayID,
		Generation: scope.PreviousGeneration, Head: scope.PreviousHead.floor(),
		Successor: scope.Head.floor(), NewRelayID: scope.RelayID, NewGeneration: scope.Generation}
}

func (scope windowsRelayProtectedResetScope) beforeFloor(snapshot windowsRelayFloorSnapshot,
	kind relayfloor.Kind) ([]byte, error) {
	if snapshot.state == windowsRelayFloorClean {
		return snapshot.raw, nil
	}
	if (snapshot.state != windowsRelayFloorIntentBefore && snapshot.state != windowsRelayFloorIntentAfter) ||
		len(snapshot.records) == 0 {
		return nil, errWindowsRelayProtectedReset
	}
	intent := snapshot.records[len(snapshot.records)-1]
	operation, err := scope.operation(kind)
	if err != nil || intent.Phase != "INTENT" || intent.Operation != operation ||
		intent.Command == nil || *intent.Command != scope.command(kind) {
		return nil, errWindowsRelayProtectedReset
	}
	return intent.BeforeRaw, nil
}

func (scope windowsRelayProtectedResetScope) matchesFloor(floor *relayfloor.Floor, kind relayfloor.Kind) bool {
	protocol := scope.Protocol
	if protocol == 0 {
		protocol = 3
	}
	if floor == nil || floor.MinimumProtocol != protocol || floor.Project != scope.Project {
		return false
	}
	a := floor.Authority
	if a.GenesisAvailable != nil || a.Pending != nil {
		return false
	}
	if kind == relayfloor.CommitReset && a.Quarantined == nil && a.Reset == nil {
		return a.RelayID == scope.RelayID && a.Generation == scope.Generation && a.Committed == scope.Head.floor()
	}
	if a.RelayID != scope.RelayID || a.Generation != scope.PreviousGeneration ||
		a.Committed != scope.PreviousHead.floor() || a.Quarantined == nil || !*a.Quarantined {
		return false
	}
	if kind == relayfloor.StageReset {
		return a.Reset == nil ||
			a.Reset.RelayID == scope.RelayID && a.Reset.Generation == scope.Generation &&
				a.Reset.Head == scope.Head.floor() && a.Reset.Phase == "ready"
	}
	if a.Reset == nil || a.Reset.RelayID != scope.RelayID ||
		a.Reset.Generation != scope.Generation || a.Reset.Head != scope.Head.floor() {
		return false
	}
	if kind == relayfloor.AuthorizeReset {
		return a.Reset.Phase == "ready" || a.Reset.Phase == "issued"
	}
	return kind == relayfloor.CommitReset && a.Reset.Phase == "issued"
}

func advanceWindowsRelayProtectedResetHeld(ctx context.Context, lease *windowsRelayHostOperationLease,
	root string, owner *windows.SID, scope windowsRelayProtectedResetScope, kind relayfloor.Kind,
	verifyStopped func() error, verifyConsent func(windowsRelayProtectedResetScope) error,
	verifySeeded func() error) error {
	if ctx == nil || ctx.Err() != nil || lease == nil || lease.file == 0 ||
		owner == nil || !owner.IsValid() || !scope.valid() || verifyStopped == nil || verifyConsent == nil ||
		(kind != relayfloor.StageReset && kind != relayfloor.AuthorizeReset && kind != relayfloor.CommitReset) ||
		(kind == relayfloor.CommitReset && verifySeeded == nil) || verifyStopped() != nil || verifyConsent(scope) != nil {
		return errWindowsRelayProtectedReset
	}
	dir, err := openWindowsRelayFloorDirectoryExistingProtected(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	defer dir.close()
	snapshot, err := dir.readHostVerifiedSnapshot(root)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	operation, err := scope.operation(kind)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	command := scope.command(kind)
	before, err := scope.beforeFloor(snapshot, kind)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	floor, err := relayfloor.Decode(before)
	if err != nil || !scope.matchesFloor(&floor, kind) {
		return errWindowsRelayProtectedReset
	}
	// An APPLIED F with an old pending document is the one admissible
	// cross-store crash boundary. Reconcile only the exact committed scope.
	committed := snapshot.state == windowsRelayFloorClean && floor.Authority.Generation == scope.Generation
	document, err := readWindowsRelayDenyPolicyDocument(lease, scope.Project, scope.RelayID,
		scope.PreviousGeneration)
	if committed && err != nil {
		document, err = readWindowsRelayDenyPolicyDocument(lease, scope.Project, scope.RelayID, scope.Generation)
	}
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	defer clear(document.key[:])
	changed := false
	if kind == relayfloor.StageReset {
		changed, err = document.stageGenerationReset(scope.PreviousGeneration, scope.Generation,
			scope.PreviousHead, scope.Head, scope.PolicyDigest)
		if err != nil {
			return errWindowsRelayProtectedReset
		}
		if changed && (verifyStopped() != nil || verifyConsent(scope) != nil ||
			document.save(lease, owner) != nil) {
			return errWindowsRelayProtectedReset
		}
	} else if kind == relayfloor.AuthorizeReset || !committed {
		if document.state["pending"] == nil {
			return errWindowsRelayProtectedReset
		}
		if changed, err = document.stageGenerationReset(scope.PreviousGeneration, scope.Generation,
			scope.PreviousHead, scope.Head, scope.PolicyDigest); err != nil || changed {
			return errWindowsRelayProtectedReset
		}
		// Only an already durable pending document is admissible here.
		if document.state["pending"] == nil {
			return errWindowsRelayProtectedReset
		}
	}
	if verifyStopped() != nil || verifyConsent(scope) != nil || ctx.Err() != nil {
		return errWindowsRelayProtectedReset
	}
	phaseDone := snapshot.state == windowsRelayFloorClean && ((kind == relayfloor.StageReset && floor.Authority.Reset != nil) ||
		(kind == relayfloor.AuthorizeReset && floor.Authority.Reset.Phase == "issued") ||
		(kind == relayfloor.CommitReset && committed))
	if !phaseDone {
		if kind == relayfloor.CommitReset && verifySeeded() != nil {
			return errWindowsRelayProtectedReset
		}
		if err := dir.applyHostLifecycleHeld(lease, root, operation, command, sha256.Sum256(before),
			func() (func(), error) {
				if ctx.Err() != nil || verifyStopped() != nil || verifyConsent(scope) != nil ||
					(kind == relayfloor.CommitReset && verifySeeded() != nil) {
					return nil, errWindowsRelayProtectedReset
				}
				return func() {}, nil
			}); err != nil {
			return errWindowsRelayProtectedReset
		}
	}
	if kind == relayfloor.CommitReset {
		changed, err = document.commitGenerationReset(scope.PreviousGeneration, scope.Generation,
			scope.PreviousHead, scope.Head, scope.PolicyDigest)
		if err != nil {
			return errWindowsRelayProtectedReset
		}
		if changed && (verifyStopped() != nil || verifyConsent(scope) != nil ||
			document.save(lease, owner) != nil) {
			return errWindowsRelayProtectedReset
		}
	}
	fresh, err := dir.readHostVerifiedSnapshot(root)
	if err != nil || fresh.state != windowsRelayFloorClean {
		return errWindowsRelayProtectedReset
	}
	verified, err := relayfloor.Decode(fresh.raw)
	if err != nil || !scope.matchesFloor(&verified, kind) {
		return errWindowsRelayProtectedReset
	}
	if kind == relayfloor.StageReset && (verified.Authority.Reset == nil || verified.Authority.Reset.Phase != "ready") ||
		kind == relayfloor.AuthorizeReset && (verified.Authority.Reset == nil || verified.Authority.Reset.Phase != "issued") ||
		kind == relayfloor.CommitReset && verified.Authority.Generation != scope.Generation {
		return errWindowsRelayProtectedReset
	}
	if verifyStopped() != nil || verifyConsent(scope) != nil || ctx.Err() != nil {
		return errWindowsRelayProtectedReset
	}
	return nil
}
