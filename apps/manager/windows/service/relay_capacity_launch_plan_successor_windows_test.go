//go:build windows

package main

import "testing"

func TestWindowsRelaySuccessorPlanRequiresRetiredOpen(t *testing.T) {
	command := map[string]any{"commandRevision": "2", "capacityRevision": "1", "desiredState": "OPEN"}
	intent := map[string]any{"phase": "RETIRE_INTENT"}
	retired := map[string]any{"phase": "RETIRED", "command": command, "recordDigest": "head"}
	if _, got, ok := windowsRelaySuccessorPlanRetiredCommand([]map[string]any{intent, retired}); !ok || got["desiredState"] != "OPEN" {
		t.Fatal("exact retired predecessor refused")
	}
	live := map[string]any{"commandRevision": "34", "capacityRevision": "17", "desiredState": "OPEN"}
	liveRetired := map[string]any{"phase": "RETIRED", "command": live, "recordDigest": "head"}
	if _, got, ok := windowsRelaySuccessorPlanRetiredCommand([]map[string]any{intent, liveRetired}); !ok || got["capacityRevision"] != "17" {
		t.Fatal("retired live policy P17/C34 refused")
	}
	for _, records := range [][]map[string]any{
		{retired},
		{map[string]any{"phase": "OPEN_CONFIRMED"}, retired},
		{intent, map[string]any{"phase": "RESTART_CLOSED", "command": command, "recordDigest": "head"}},
		{intent, map[string]any{"phase": "RETIRED", "command": map[string]any{"commandRevision": "1", "capacityRevision": "1", "desiredState": "OPEN"}, "recordDigest": "head"}},
		{intent, map[string]any{"phase": "RETIRED", "command": map[string]any{"commandRevision": "2", "capacityRevision": "1", "desiredState": "DRAIN"}, "recordDigest": "head"}},
		{intent, map[string]any{"phase": "RETIRED", "command": map[string]any{"commandRevision": "2", "capacityRevision": "17", "desiredState": "OPEN"}, "recordDigest": "head"}},
		{intent, map[string]any{"phase": "RETIRED", "command": map[string]any{"commandRevision": "35", "capacityRevision": "17", "desiredState": "OPEN"}, "recordDigest": "head"}},
	} {
		if _, _, ok := windowsRelaySuccessorPlanRetiredCommand(records); ok {
			t.Fatal("non-retired or non-OPEN predecessor admitted")
		}
	}
}

func TestWindowsRelaySuccessorPlanClosedLineage(t *testing.T) {
	retired := map[string]any{"phase": "RETIRED"}
	intent := map[string]any{"phase": "RESTART_F_INTENT"}
	closed := map[string]any{"phase": "RESTART_CLOSED"}
	for _, tail := range []string{"RESTART_CLOSED", "DRAIN_INTENT", "DRAINED", "POLICY_COMMITTED", "OPEN_INTENT", "OPEN_CONFIRMED"} {
		records := []map[string]any{retired, intent, closed}
		if tail != "RESTART_CLOSED" {
			records = append(records, map[string]any{"phase": tail})
		}
		got, old, ok := windowsRelaySuccessorPlanClosedCommand(records)
		if !ok || got["phase"] != "RESTART_CLOSED" || old["phase"] != "RETIRED" {
			t.Fatalf("closed successor lineage rejected at %s", tail)
		}
	}
	for _, records := range [][]map[string]any{
		{retired, intent, map[string]any{"phase": "DRAIN_INTENT"}},
		{retired, map[string]any{"phase": "OPEN_INTENT"}, closed},
		{retired, intent, closed, map[string]any{"phase": "RETIRED"}},
	} {
		if _, _, ok := windowsRelaySuccessorPlanClosedCommand(records); ok {
			t.Fatal("invalid closed lineage admitted")
		}
	}
}
