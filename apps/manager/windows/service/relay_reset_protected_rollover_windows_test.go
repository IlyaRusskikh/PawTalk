//go:build windows

package main

import (
	"bytes"
	"errors"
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

func TestWindowsProtectedResetRolloverFaultAtEveryArchiveAndRemoveBoundary(t *testing.T) {
	old := [3][]byte{[]byte("consent"), []byte("scope"), []byte("handoff")}
	for fault := 1; fault <= 11; fault++ {
		t.Run(strings.Repeat("step", fault), func(t *testing.T) {
			fixed := map[int][]byte{0: bytes.Clone(old[0]), 1: bytes.Clone(old[1]), 2: bytes.Clone(old[2])}
			archive := map[int][]byte{}
			steps := 0
			fail := func() error {
				steps++
				if steps == fault {
					return errors.New("simulated process loss after a filesystem boundary")
				}
				return nil
			}
			ops := func(inject bool) windowsRelayRolloverFileOps {
				return windowsRelayRolloverFileOps{
					readArchive: func(i int) ([]byte, bool, error) {
						raw, ok := archive[i]
						return bytes.Clone(raw), ok, nil
					},
					createArchive: func(i int, raw []byte) error {
						archive[i] = bytes.Clone(raw)
						if inject {
							return fail()
						}
						return nil
					},
					removeFixed: func(i int) error {
						delete(fixed, i)
						if inject {
							return fail()
						}
						return nil
					},
					flush: func() error {
						if inject {
							return fail()
						}
						return nil
					},
				}
			}
			present := [3]bool{true, true, true}
			_ = commitWindowsRelayRolloverFiles(old, present, ops(true))
			var replay [3][]byte
			for i := range replay {
				active, activeFound := fixed[i]
				archived, archivedFound := archive[i]
				var err error
				replay[i], err = resolveWindowsRelayRolloverBytes(active, activeFound, archived, archivedFound)
				if err != nil {
					t.Fatalf("valid predecessor rejected after step %d: %v", fault, err)
				}
				present[i] = activeFound
			}
			if err := commitWindowsRelayRolloverFiles(replay, present, ops(false)); err != nil {
				t.Fatalf("exact replay failed after step %d: %v", fault, err)
			}
			for i := range old {
				if !bytes.Equal(archive[i], old[i]) {
					t.Fatal("archived predecessor changed")
				}
			}
			if _, ok := fixed[0]; ok {
				t.Fatal("old consent still active")
			}
			if _, ok := fixed[1]; ok {
				t.Fatal("old scope still active")
			}
			if !bytes.Equal(fixed[2], old[2]) {
				t.Fatal("old handoff retired before successor commit")
			}
		})
	}
}
