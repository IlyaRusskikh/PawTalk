//go:build windows

package main

import (
	"strings"
	"testing"

	"pawtalk/manager-host/relayfloor"
)

func TestWindowsProtectedResetResumeRequiresMatchingHostAndPolicyPhase(t *testing.T) {
	key, marker, raw, old, digest := testWindowsRelayDenyPolicyFixture(t)
	scope := windowsRelayProtectedResetScope{Project: "pawtalk-" + strings.Repeat("a", 12),
		RelayID: strings.Repeat("b", 64), PreviousGeneration: strings.Repeat("c", 64),
		Generation: strings.Repeat("4", 64), RuntimeID: strings.Repeat("5", 32),
		PreviousHead: windowsRelayDenyTransitionHead{Revision: 1, Operation: old.operation, Digest: old.digest},
		Head:         windowsRelayDenyTransitionHead{Revision: 1, Operation: strings.Repeat("6", 64), Digest: strings.Repeat("7", 64)},
		PolicyDigest: digest, Proposal: strings.Repeat("8", 64)}
	doc, err := decodeWindowsRelayDenyPolicyDocument(key, marker, raw, scope.Project, scope.RelayID, scope.PreviousGeneration)
	if err != nil {
		t.Fatal(err)
	}
	quarantined := true
	floor := relayfloor.Floor{Schema: 2, Project: scope.Project, MinimumProtocol: 3,
		Authority: relayfloor.Authority{RelayID: scope.RelayID, Generation: scope.PreviousGeneration,
			Committed: scope.PreviousHead.floor(), Quarantined: &quarantined}}
	check := func(want windowsRelayProtectedResetPhase) {
		t.Helper()
		actual, err := classifyWindowsRelayProtectedResetPhase(scope, floor, &doc)
		if err != nil || actual != want {
			t.Fatalf("phase: got %d err %v, want %d", actual, err, want)
		}
	}
	rejectUnqualifiedProtocol := func() {
		t.Helper()
		for _, protocol := range []int{4, 5} {
			candidate := floor
			candidate.MinimumProtocol = protocol
			if phase, err := classifyWindowsRelayProtectedResetPhase(scope, candidate, &doc); err == nil || phase != 0 {
				t.Fatalf("accepted protocol %d reset checkpoint without a qualified worker", protocol)
			}
		}
	}
	check(windowsRelayProtectedResetPrepared)
	rejectUnqualifiedProtocol()
	// F may never advance to ready before the protected pending policy is durable.
	staged, err := relayfloor.Plan(mustJSON(t, floor), scope.command(relayfloor.StageReset))
	if err != nil {
		t.Fatal(err)
	}
	ready, err := relayfloor.Decode(staged)
	if err != nil {
		t.Fatal(err)
	}
	if phase, err := classifyWindowsRelayProtectedResetPhase(scope, ready, &doc); err == nil || phase != 0 {
		t.Fatal("accepted ready F without pending deny-policy")
	}
	if changed, err := doc.stageGenerationReset(scope.PreviousGeneration, scope.Generation,
		scope.PreviousHead, scope.Head, scope.PolicyDigest); err != nil || !changed {
		t.Fatal("stage policy", err)
	}
	floor = ready
	check(windowsRelayProtectedResetReady)
	rejectUnqualifiedProtocol()
	issued, err := relayfloor.Plan(staged, scope.command(relayfloor.AuthorizeReset))
	if err != nil {
		t.Fatal(err)
	}
	floor, err = relayfloor.Decode(issued)
	if err != nil {
		t.Fatal(err)
	}
	check(windowsRelayProtectedResetIssued)
	rejectUnqualifiedProtocol()
	committed, err := relayfloor.Plan(issued, scope.command(relayfloor.CommitReset))
	if err != nil {
		t.Fatal(err)
	}
	floor, err = relayfloor.Decode(committed)
	if err != nil {
		t.Fatal(err)
	}
	if phase, err := classifyWindowsRelayProtectedResetPhase(scope, floor, &doc); err != nil || phase != windowsRelayProtectedResetCommitPending {
		t.Fatal("did not isolate exact committed F with pending policy")
	}
	rejectUnqualifiedProtocol()
	if changed, err := doc.commitGenerationReset(scope.PreviousGeneration, scope.Generation,
		scope.PreviousHead, scope.Head, scope.PolicyDigest); err != nil || !changed {
		t.Fatal("commit policy", err)
	}
	saved, err := doc.encode()
	if err != nil {
		t.Fatal(err)
	}
	doc, err = decodeWindowsRelayDenyPolicyDocument(key, marker, saved, scope.Project, scope.RelayID, scope.Generation)
	if err != nil {
		t.Fatal(err)
	}
	check(windowsRelayProtectedResetCommitted)
	rejectUnqualifiedProtocol()
	altered := scope
	altered.PolicyDigest = strings.Repeat("f", 64)
	if phase, err := classifyWindowsRelayProtectedResetPhase(altered, floor, &doc); err == nil || phase != 0 {
		t.Fatal("accepted changed protected policy")
	}
}

func TestWindowsProtectedResetAdvancedProtocolCrashPhases(t *testing.T) {
	key, marker, raw, old, digest := testWindowsRelayDenyPolicyFixture(t)
	for _, protocol := range []int{4, 5, 6} {
		t.Run(string(rune('0'+protocol)), func(t *testing.T) {
			scope := windowsRelayProtectedResetScope{Protocol: protocol,
				Project: "pawtalk-" + strings.Repeat("a", 12), RelayID: strings.Repeat("b", 64),
				PreviousGeneration: strings.Repeat("c", 64), Generation: strings.Repeat("4", 64),
				RuntimeID:    strings.Repeat("5", 32),
				PreviousHead: windowsRelayDenyTransitionHead{Revision: 1, Operation: old.operation, Digest: old.digest},
				Head:         windowsRelayDenyTransitionHead{Revision: 1, Operation: strings.Repeat("6", 64), Digest: strings.Repeat("7", 64)},
				PolicyDigest: digest, Proposal: strings.Repeat("8", 64)}
			doc, err := decodeWindowsRelayDenyPolicyDocument(key, marker, raw, scope.Project, scope.RelayID, scope.PreviousGeneration)
			if err != nil {
				t.Fatal(err)
			}
			quarantined := true
			floor := relayfloor.Floor{Schema: 2, Project: scope.Project, MinimumProtocol: protocol,
				Authority: relayfloor.Authority{RelayID: scope.RelayID, Generation: scope.PreviousGeneration,
					Committed: scope.PreviousHead.floor(), Quarantined: &quarantined}}
			check := func(want windowsRelayProtectedResetPhase) {
				t.Helper()
				got, err := classifyWindowsRelayProtectedResetPhase(scope, floor, &doc)
				if err != nil || got != want {
					t.Fatalf("phase got %d, want %d: %v", got, want, err)
				}
			}
			check(windowsRelayProtectedResetPrepared)
			if _, err := doc.stageGenerationReset(scope.PreviousGeneration, scope.Generation,
				scope.PreviousHead, scope.Head, scope.PolicyDigest); err != nil {
				t.Fatal(err)
			}
			for _, step := range []struct {
				kind relayfloor.Kind
				want windowsRelayProtectedResetPhase
			}{
				{relayfloor.StageReset, windowsRelayProtectedResetReady},
				{relayfloor.AuthorizeReset, windowsRelayProtectedResetIssued},
				{relayfloor.CommitReset, windowsRelayProtectedResetCommitPending},
			} {
				encoded, err := relayfloor.Plan(mustJSON(t, floor), scope.command(step.kind))
				if err != nil {
					t.Fatal(err)
				}
				floor, err = relayfloor.Decode(encoded)
				if err != nil {
					t.Fatal(err)
				}
				check(step.want)
			}
			if _, err := doc.commitGenerationReset(scope.PreviousGeneration, scope.Generation,
				scope.PreviousHead, scope.Head, scope.PolicyDigest); err != nil {
				t.Fatal(err)
			}
			encoded, err := doc.encode()
			if err != nil {
				t.Fatal(err)
			}
			doc, err = decodeWindowsRelayDenyPolicyDocument(key, marker, encoded,
				scope.Project, scope.RelayID, scope.Generation)
			if err != nil {
				t.Fatal(err)
			}
			check(windowsRelayProtectedResetCommitted)
		})
	}
}
