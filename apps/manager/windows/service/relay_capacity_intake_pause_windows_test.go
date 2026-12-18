//go:build windows

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWindowsRelayCapacityPausedStatusRequiresExactOwnerAndPausedMode(t *testing.T) {
	binding := windowsRelayWorkerBinding{Project: "pawtalk-123456789abc",
		RelayID: strings.Repeat("a", 64), Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	head := windowsRelayAuthorityHead{Revision: 2, Operation: strings.Repeat("d", 64), Digest: strings.Repeat("e", 64)}
	stateBinding := strings.Repeat("f", 64)
	operation := strings.Repeat("1", 64)
	frame := map[string]any{"binding": binding, "stateBinding": stateBinding, "head": head,
		"sample": map[string]any{"mode": "paused-ingress", "changed": false,
			"operation": operation, "revision": 2, "headOperation": head.Operation, "digest": head.Digest}}
	encode := func() []byte { raw, _ := json.Marshal(frame); return raw }
	if !windowsRelayCapacityPausedStatusMatches(encode(), binding, stateBinding, head, operation) {
		t.Fatal("exact independent paused status rejected")
	}
	frame["sample"].(map[string]any)["mode"] = "running"
	if windowsRelayCapacityPausedStatusMatches(encode(), binding, stateBinding, head, operation) {
		t.Fatal("running intake accepted")
	}
	frame["sample"].(map[string]any)["mode"] = "paused-ingress"
	frame["sample"].(map[string]any)["changed"] = true
	if windowsRelayCapacityPausedStatusMatches(encode(), binding, stateBinding, head, operation) {
		t.Fatal("changing intake accepted as stable pause")
	}
	frame["sample"].(map[string]any)["changed"] = false
	if windowsRelayCapacityPausedStatusMatches(encode(), binding, strings.Repeat("0", 64), head, operation) {
		t.Fatal("foreign state binding accepted")
	}
	foreign := head
	foreign.Revision++
	if windowsRelayCapacityPausedStatusMatches(encode(), binding, stateBinding, foreign, operation) {
		t.Fatal("stale F head accepted")
	}
	if windowsRelayCapacityPausedStatusMatches(encode(), binding, stateBinding, head, strings.Repeat("2", 64)) {
		t.Fatal("foreign status operation accepted")
	}
}
