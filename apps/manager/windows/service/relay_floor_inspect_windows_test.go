//go:build windows

package main

import (
	"crypto/sha256"
	"testing"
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
