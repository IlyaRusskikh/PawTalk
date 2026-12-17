//go:build windows

package main

import (
	"bytes"
	"crypto/sha256"
	"errors"

	"pawtalk/manager-host/relayfloor"
)

var errWindowsRelayNativeFloorPlan = errors.New("native Relay Host floor request does not match verified F")

type windowsRelayNativeFloorPlan struct {
	beforeHash [sha256.Size]byte
	afterRaw   []byte
	write      bool
}

// The caller must obtain this snapshot with readHostVerifiedSnapshot while
// holding operation.lock and the native F lock. This planner never accepts a
// caller-supplied successor F. It covers new requests and exact retries of a
// retained INTENT/APPLIED record without treating a different operation as
// recovery of the previous one.
func planWindowsRelayNativeFloorRequest(verified windowsRelayVerifiedTransition,
	snapshot windowsRelayFloorSnapshot) (windowsRelayNativeFloorPlan, error) {
	denied := windowsRelayNativeFloorPlan{}
	if len(snapshot.raw) == 0 || len(snapshot.records) == 0 ||
		verified.command.Project == "" || verified.command.RelayID == "" || verified.command.Generation == "" {
		return denied, errWindowsRelayNativeFloorPlan
	}
	if verified.command.Kind == "" {
		if snapshot.state != windowsRelayFloorClean || verified.operation != "" {
			return denied, errWindowsRelayNativeFloorPlan
		}
		floor, err := relayfloor.Decode(snapshot.raw)
		if err != nil || floor.Project != verified.command.Project ||
			floor.Authority.RelayID != verified.command.RelayID ||
			floor.Authority.Generation != verified.command.Generation ||
			floor.Authority.Committed != verified.command.Head ||
			floor.Authority.Pending != nil || floor.Authority.GenesisAvailable != nil ||
			floor.Authority.Quarantined != nil || floor.Authority.Reset != nil {
			return denied, errWindowsRelayNativeFloorPlan
		}
		return windowsRelayNativeFloorPlan{beforeHash: sha256.Sum256(snapshot.raw)}, nil
	}
	if !windowsRelayFloorOperation.MatchString(verified.operation) {
		return denied, errWindowsRelayNativeFloorPlan
	}
	before := snapshot.raw
	last := snapshot.records[len(snapshot.records)-1]
	retry := false
	switch snapshot.state {
	case windowsRelayFloorClean:
		if last.Phase == "APPLIED" && last.Operation == verified.operation {
			if len(snapshot.records) < 2 {
				return denied, errWindowsRelayNativeFloorPlan
			}
			intent := snapshot.records[len(snapshot.records)-2]
			if intent.Phase != "INTENT" || intent.Operation != verified.operation ||
				intent.Command == nil || *intent.Command != verified.command {
				return denied, errWindowsRelayNativeFloorPlan
			}
			before = intent.BeforeRaw
			retry = true
		}
	case windowsRelayFloorIntentBefore, windowsRelayFloorIntentAfter:
		if last.Phase != "INTENT" || last.Operation != verified.operation ||
			last.Command == nil || *last.Command != verified.command {
			return denied, errWindowsRelayNativeFloorPlan
		}
		before = last.BeforeRaw
		retry = true
	default:
		return denied, errWindowsRelayNativeFloorPlan
	}
	after, err := relayfloor.Plan(before, verified.command)
	if err != nil || len(after) == 0 {
		return denied, errWindowsRelayNativeFloorPlan
	}
	if retry {
		if snapshot.state == windowsRelayFloorIntentBefore && !bytes.Equal(snapshot.raw, before) ||
			(snapshot.state == windowsRelayFloorIntentAfter || snapshot.state == windowsRelayFloorClean) &&
				!bytes.Equal(snapshot.raw, after) {
			return denied, errWindowsRelayNativeFloorPlan
		}
	}
	return windowsRelayNativeFloorPlan{beforeHash: sha256.Sum256(before), afterRaw: after, write: true}, nil
}
