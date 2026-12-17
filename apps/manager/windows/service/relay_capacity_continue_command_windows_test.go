//go:build windows

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func testWindowsRelayCapacityContinueCommand() string {
	raw, _ := json.Marshal(windowsRelayCapacityContinueCommand{Action: "continue-native",
		Project: "pawtalk-123456789abc", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), OperationID: strings.Repeat("c", 64)})
	return string(raw)
}

func TestWindowsRelayCapacityContinueExactOperatorScope(t *testing.T) {
	valid := testWindowsRelayCapacityContinueCommand()
	if _, ok := parseWindowsRelayCapacityContinueCommand(valid); !ok {
		t.Fatal("exact continuation rejected")
	}
	for name, raw := range map[string]string{
		"wrong action":    strings.Replace(valid, "continue-native", "prepare-native", 1),
		"wrong operation": strings.Replace(valid, strings.Repeat("c", 64), "foreign", 1),
		"extra field":     strings.Replace(valid, `"action":`, `"extra":1,"action":`, 1),
		"duplicate":       strings.Replace(valid, `"action":`, `"action":"continue-native","action":`, 1),
		"noncanonical":    " " + valid,
	} {
		t.Run(name, func(t *testing.T) {
			if _, ok := parseWindowsRelayCapacityContinueCommand(raw); ok {
				t.Fatal("foreign continuation admitted")
			}
		})
	}
	owner := &windowsRelayResidentOwner{root: t.TempDir(), life: t.Context()}
	if _, err := owner.continueCapacityNative(t.Context(), valid, func() bool { return true }); err == nil {
		t.Fatal("continuation without pinned native Server admitted")
	}
}

func TestWindowsRelayCapacitySameNativePlanRejectsChangedArtifactOrScope(t *testing.T) {
	prior := windowsRelayQualifiedInstalledPlan{native: true, root: `C:\PawTalk`, serverImage: `C:\PawTalk\server.exe`,
		stateBinding: strings.Repeat("a", 64), archiveSHA256: strings.Repeat("b", 64),
		binding: windowsRelayWorkerBinding{Project: "pawtalk-123456789abc", RelayID: strings.Repeat("c", 64),
			Generation: strings.Repeat("d", 64), RuntimeID: strings.Repeat("e", 32)}}
	current := prior
	current.binding.RuntimeID = strings.Repeat("f", 32)
	current.floorSHA256 = strings.Repeat("1", 64)
	if !windowsRelayCapacitySameNativePlan(prior, current) {
		t.Fatal("fresh native inspector nonce/F hash rejected")
	}
	current.imageSHA256[0] = 1
	if windowsRelayCapacitySameNativePlan(prior, current) {
		t.Fatal("changed Server image admitted")
	}
	current = prior
	current.binding.Generation = strings.Repeat("f", 64)
	if windowsRelayCapacitySameNativePlan(prior, current) {
		t.Fatal("changed Relay generation admitted")
	}
	current = prior
	current.native = false
	if windowsRelayCapacitySameNativePlan(prior, current) {
		t.Fatal("legacy plan admitted as native")
	}
}
