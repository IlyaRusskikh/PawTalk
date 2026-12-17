//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"pawtalk/manager-host/relayfloor"
)

func TestWindowsRelayNativeFloorSnapshotQualification(t *testing.T) {
	raw := testWindowsFloorRaw()
	view, err := qualifyWindowsRelayNativeFloorSnapshot(windowsRelayFloorSnapshot{
		raw: raw, state: windowsRelayFloorClean,
	})
	if err != nil || view.floor.Project != testWindowsFloorProject || view.rawHash != sha256.Sum256(raw) {
		t.Fatalf("qualified native F snapshot: %+v, %v", view, err)
	}
	for _, candidate := range []windowsRelayFloorSnapshot{
		{raw: raw, state: windowsRelayFloorIntentBefore},
		{raw: raw, state: windowsRelayFloorIntentAfter},
		{raw: []byte(`{"schema":2,"schema":2}`), state: windowsRelayFloorClean},
		{raw: []byte(`{"schema":2}`), state: windowsRelayFloorClean},
	} {
		if _, err := qualifyWindowsRelayNativeFloorSnapshot(candidate); err == nil {
			t.Fatalf("unqualified F snapshot accepted: %+v", candidate)
		}
	}
}

func TestWindowsRelayNativePlanRequiresExactAuthenticatedFloor(t *testing.T) {
	raw := testWindowsFloorRaw()
	floor, err := relayfloor.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(raw)
	view := windowsRelayNativeFloorView{floor: floor, rawHash: hash}
	plan := windowsRelayQualifiedInstalledPlan{binding: windowsRelayWorkerBinding{
		Project: floor.Project, RelayID: floor.Authority.RelayID, Generation: floor.Authority.Generation,
	}}
	reply := windowsRelayInstalledPlanResponse{AuthorityMode: "native", FloorSHA256: hex.EncodeToString(hash[:])}
	if !windowsRelayNativeFloorMatchesInstalledPlan(plan, reply, view) {
		t.Fatal("exact native floor rejected")
	}
	for _, variant := range []string{"legacy", "other project", "other relay", "other generation", "other hash", "pending", "quarantined"} {
		t.Run(variant, func(t *testing.T) {
			candidatePlan, candidateReply, candidateView := plan, reply, view
			switch variant {
			case "legacy":
				candidateReply.AuthorityMode = "legacy"
			case "other project":
				candidatePlan.binding.Project = "pawtalk-000000000000"
			case "other relay":
				candidatePlan.binding.RelayID = strings.Repeat("0", 64)
			case "other generation":
				candidatePlan.binding.Generation = strings.Repeat("0", 64)
			case "other hash":
				candidateReply.FloorSHA256 = strings.Repeat("0", 64)
			case "pending":
				pending := candidateView.floor.Authority.Committed
				candidateView.floor.Authority.Pending = &pending
			case "quarantined":
				quarantined := true
				candidateView.floor.Authority.Quarantined = &quarantined
			}
			if windowsRelayNativeFloorMatchesInstalledPlan(candidatePlan, candidateReply, candidateView) {
				t.Fatal("foreign or unsafe native floor accepted")
			}
		})
	}
}
