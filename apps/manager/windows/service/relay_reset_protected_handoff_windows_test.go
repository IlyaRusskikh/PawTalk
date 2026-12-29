//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func testWindowsRelayProtectedCommunityHandoff() windowsRelayProtectedCommunityHandoff {
	return windowsRelayProtectedCommunityHandoff{Schema: 1, Project: "pawtalk-" + strings.Repeat("1", 12),
		RelayID: strings.Repeat("2", 64), Previous: strings.Repeat("3", 64), Generation: strings.Repeat("4", 64),
		Operation: strings.Repeat("5", 64), Proposal: strings.Repeat("6", 64),
		InstalledSHA256: strings.Repeat("7", 64), ServerSHA256: strings.Repeat("8", 64),
		Volume: "pawtalk-" + strings.Repeat("1", 12), Room: windowsRelayRetirementIdentity{Volume: 1, File: 2},
		Head:         windowsRelayDenyTransitionHead{Revision: 1, Operation: strings.Repeat("5", 64), Digest: strings.Repeat("9", 64)},
		PolicyDigest: strings.Repeat("a", 64), RetirementDigest: strings.Repeat("b", 64), FloorSHA256: strings.Repeat("c", 64)}
}

func TestWindowsProtectedCommunityHandoffOnlyAdmitsExactCommittedScope(t *testing.T) {
	valid := testWindowsRelayProtectedCommunityHandoff()
	wire, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeWindowsRelayProtectedCommunityHandoff(wire)
	if err != nil || decoded != valid {
		t.Fatal("exact immutable handoff rejected", err)
	}
	for name, mutate := range map[string]func(*windowsRelayProtectedCommunityHandoff){
		"short project":     func(v *windowsRelayProtectedCommunityHandoff) { v.Project = "p" },
		"changed operation": func(v *windowsRelayProtectedCommunityHandoff) { v.Operation = strings.Repeat("d", 64) },
		"same generation":   func(v *windowsRelayProtectedCommunityHandoff) { v.Generation = v.Previous },
		"missing room":      func(v *windowsRelayProtectedCommunityHandoff) { v.Room.File = 0 },
		"missing floor":     func(v *windowsRelayProtectedCommunityHandoff) { v.FloorSHA256 = "" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := valid
			mutate(&candidate)
			body, err := json.Marshal(candidate)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeWindowsRelayProtectedCommunityHandoff(body); err == nil {
				t.Fatal("foreign or partial handoff accepted")
			}
		})
	}
	if _, err := decodeWindowsRelayProtectedCommunityHandoff(bytes.Replace(wire, []byte(`"schema":1`),
		[]byte(`"schema":1,"schema":1`), 1)); err == nil {
		t.Fatal("duplicate handoff field accepted")
	}
	if _, err := decodeWindowsRelayProtectedCommunityHandoff(append(bytes.Clone(wire), '\n')); err == nil {
		t.Fatal("noncanonical handoff accepted")
	}
}

func TestWindowsProtectedCommunityHandoffACLReadOnlyForService(t *testing.T) {
	good, err := windows.SecurityDescriptorFromString("O:SYD:P(A;;GA;;;BA)(A;;GA;;;SY)(A;;GRGX;;;LS)")
	if err != nil || !windowsRelayReadOnlyDescriptorSecurity(good, false) {
		t.Fatal("handoff ACL is not the protected LocalService read-only contract", err)
	}
	bad, err := windows.SecurityDescriptorFromString("O:SYD:P(A;;GA;;;BA)(A;;GA;;;SY)(A;;GA;;;LS)")
	if err != nil || windowsRelayReadOnlyDescriptorSecurity(bad, false) {
		t.Fatal("service write access admitted for protected handoff", err)
	}
}

func TestWindowsProtectedCommunitySCMRequiresExactOperationAndWitness(t *testing.T) {
	service, launcher, root := fixtureStoppedRelaySCM(t)
	name := serviceName("server", root)
	operation := strings.Repeat("d", 64)
	if got, err := windowsRelayRequestedProtectedCommunity(root,
		[]string{name, windowsRelayProtectedCommunityArgument, operation}); err != nil || got != operation {
		t.Fatal("exact postreset mode rejected", err)
	}
	for _, args := range [][]string{{name, windowsRelayProtectedCommunityArgument},
		{name, windowsRelayProtectedCommunityArgument, operation, "extra"},
		{name, "relay-reset-community-v2", operation},
		{name, windowsRelayProtectedCommunityArgument, strings.ToUpper(operation)},
		{"foreign", windowsRelayProtectedCommunityArgument, operation}} {
		if _, err := windowsRelayRequestedProtectedCommunity(root, args); !errors.Is(err, errWindowsRelayProtectedReset) {
			t.Fatalf("unqualified SCM args accepted: %v", args)
		}
	}
	if err := requestWindowsRelayProtectedCommunity(service, launcher, root, operation); err == nil || service.startCalls != 0 {
		t.Fatal("stopped SCM launched without a committed protected handoff")
	}
	if err := launchWithObservedJob(t.Context(), root,
		[]string{"run-protected-reset-community", operation}, 0, true, nil); !errors.Is(err, errWindowsRelayCommunityRecovery) {
		t.Fatal("postreset Community launched without inherited fenced Job", err)
	}
}

func TestWindowsProtectedResetResultRequiresExactArchivedIdentity(t *testing.T) {
	marker := testWindowsRelayProtectedCommunityHandoff()
	result := windowsRelayProtectedResetResult{Schema: 1, Project: marker.Project, RelayID: marker.RelayID,
		Generation: marker.Generation, OperationID: marker.Operation, RecordedAtMS: 1}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeWindowsRelayProtectedResetResult(append(raw, '\n'))
	if err != nil || decoded != result {
		t.Fatal("valid durable result rejected", err)
	}
	for name, change := range map[string]func(*windowsRelayProtectedResetResult){
		"missing operation": func(v *windowsRelayProtectedResetResult) { v.OperationID = "" },
		"unsafe time":       func(v *windowsRelayProtectedResetResult) { v.RecordedAtMS = 1 << 53 },
	} {
		t.Run(name, func(t *testing.T) {
			modified := result
			change(&modified)
			body, err := json.Marshal(modified)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeWindowsRelayProtectedResetResult(body); err == nil {
				t.Fatal("invalid result accepted")
			}
		})
	}
}

func TestWindowsProtectedCommunityCrashResumeNeverRepeatsReset(t *testing.T) {
	for _, example := range []struct {
		name     string
		state    svc.State
		recorded bool
		want     windowsRelayProtectedCompletionAction
		denied   bool
	}{
		{"stopped before commit", svc.Stopped, false, windowsRelayProtectedRunReset, false},
		{"crash after committed result", svc.Stopped, true, windowsRelayProtectedStartCommunity, false},
		{"crash after Community start", svc.Running, false, windowsRelayProtectedVerifyCommunity, false},
		{"running with durable result", svc.Running, true, windowsRelayProtectedVerifyCommunity, false},
		{"transition is ambiguous", svc.StartPending, false, 0, true},
		{"stop transition is ambiguous", svc.StopPending, true, 0, true},
	} {
		t.Run(example.name, func(t *testing.T) {
			got, err := windowsRelayProtectedCompletionStep(example.state, example.recorded)
			if got != example.want || (err != nil) != example.denied {
				t.Fatalf("unsafe completion step %v, %v", got, err)
			}
		})
	}
}
