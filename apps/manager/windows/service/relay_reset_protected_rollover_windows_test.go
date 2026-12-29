//go:build windows

package main

import (
	"strings"
	"testing"
)

func TestWindowsProtectedResetRolloverRequiresExactTerminalPredecessor(t *testing.T) {
	marker := testWindowsRelayProtectedCommunityHandoff()
	record := windowsRelayProtectedResetRecord{Schema: 1, Project: marker.Project, RelayID: marker.RelayID,
		PreviousGeneration: marker.Previous, Generation: marker.Generation, Proposal: marker.Proposal,
		Head: marker.Head, PolicyDigest: marker.PolicyDigest}
	result := windowsRelayProtectedResetResult{Schema: 1, Project: marker.Project, RelayID: marker.RelayID,
		Generation: marker.Generation, OperationID: marker.Operation, RecordedAtMS: 1}
	next := strings.Repeat("d", 64)
	check := func(r windowsRelayProtectedResetRecord, m windowsRelayProtectedCommunityHandoff,
		v windowsRelayProtectedResetResult, proposal string) bool {
		return qualifyWindowsRelayPriorResetRollover(r, m, v, marker.Project, marker.RelayID,
			marker.Generation, proposal)
	}
	if !check(record, marker, result, next) {
		t.Fatal("exact terminal predecessor rejected")
	}
	for name, change := range map[string]func(*windowsRelayProtectedResetRecord, *windowsRelayProtectedCommunityHandoff,
		*windowsRelayProtectedResetResult, *string){
		"unconfirmed result": func(_ *windowsRelayProtectedResetRecord, _ *windowsRelayProtectedCommunityHandoff,
			v *windowsRelayProtectedResetResult, _ *string) {
			v.RecordedAtMS = 0
		},
		"different operation": func(_ *windowsRelayProtectedResetRecord, _ *windowsRelayProtectedCommunityHandoff,
			v *windowsRelayProtectedResetResult, _ *string) {
			v.OperationID = strings.Repeat("e", 64)
		},
		"changed policy": func(_ *windowsRelayProtectedResetRecord, m *windowsRelayProtectedCommunityHandoff,
			_ *windowsRelayProtectedResetResult, _ *string) {
			m.PolicyDigest = strings.Repeat("f", 64)
		},
		"same proposal": func(_ *windowsRelayProtectedResetRecord, _ *windowsRelayProtectedCommunityHandoff,
			_ *windowsRelayProtectedResetResult, v *string) {
			*v = marker.Proposal
		},
		"foreign generation": func(r *windowsRelayProtectedResetRecord, _ *windowsRelayProtectedCommunityHandoff,
			_ *windowsRelayProtectedResetResult, _ *string) {
			r.Generation = strings.Repeat("0", 64)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r, m, v, proposal := record, marker, result, next
			change(&r, &m, &v, &proposal)
			if check(r, m, v, proposal) {
				t.Fatal("incomplete or conflicting reset metadata accepted for rollover")
			}
		})
	}
}

func TestWindowsProtectedResetRolloverCrashReplayUsesOnlyExactArchivedBytes(t *testing.T) {
	old := []byte("old-confirmed-metadata")
	for _, example := range []struct {
		name         string
		active       []byte
		activeFound  bool
		archive      []byte
		archiveFound bool
		allowed      bool
	}{
		{"before archival", old, true, nil, false, true},
		{"after archival", old, true, old, true, true},
		{"after fixed-name removal", nil, false, old, true, true},
		{"changed fixed-name record", []byte("foreign"), true, old, true, false},
		{"missing both copies", nil, false, nil, false, false},
	} {
		t.Run(example.name, func(t *testing.T) {
			got, err := resolveWindowsRelayRolloverBytes(example.active, example.activeFound,
				example.archive, example.archiveFound)
			if (err == nil) != example.allowed || (err == nil && string(got) != string(old)) {
				t.Fatalf("unsafe metadata replay: %q, %v", got, err)
			}
		})
	}
}
