//go:build windows

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsManagedRuntimeSelectsSingleOrdinarySession(t *testing.T) {
	t.Setenv("PAWTALK_MANAGED_STDIN", "true")
	room := filepath.Join(t.TempDir(), "var", "lib", "pawtalk-data", "room")
	runtime := &protectedRuntime{store: &membershipStore{db: &sql.DB{}}}
	options := ordinaryStandaloneRuntimeOptions(runtime, room, nil)
	if options.startManagedCapacity == nil || options.bootstrapBrokerPolicy != nil || options.requireRelay {
		t.Fatal("qualified ordinary startup did not select closed managed lifecycle")
	}
	if rejected := ordinaryStandaloneRuntimeOptions(runtime, room, func(context.Context,
		*membershipStore, string) (*relayMailboxHTTPHandler, func(), error) {
		return nil, nil, nil
	}); rejected.startManagedCapacity != nil {
		t.Fatal("explicit owner was combined with ordinary managed session")
	}
}

func TestWindowsManagedPauseRequiresCompleteSameSnapshotHeads(t *testing.T) {
	f, s, c, p := strings.Repeat("a", 64), strings.Repeat("b", 64),
		strings.Repeat("c", 64), strings.Repeat("d", 64)
	observation := map[string]any{"wireVersion": "3", "schema": "READY",
		"f": map[string]any{"digest": f},
		"s": map[string]any{"capacityHeadDigest": s, "policyDigest": p},
		"c": map[string]any{"commandDigest": c}}
	raw, _ := json.Marshal(observation)
	gotF, gotS, gotC, gotP, ok := relayWindowsPauseLocalHeads(raw)
	if !ok || gotF != f || gotS != s || gotC != c || gotP != p {
		t.Fatal("complete v3 heads rejected")
	}
	for _, mutation := range []func(){
		func() { observation["wireVersion"] = "2" },
		func() { observation["c"] = nil },
		func() { observation["s"].(map[string]any)["policyDigest"] = strings.Repeat("z", 64) },
	} {
		copy := map[string]any{"wireVersion": observation["wireVersion"],
			"f": observation["f"], "s": observation["s"], "c": observation["c"]}
		mutation()
		bad, _ := json.Marshal(observation)
		if _, _, _, _, ok := relayWindowsPauseLocalHeads(bad); ok {
			t.Fatal("incomplete or invalid pause heads accepted")
		}
		observation = copy
	}
}

func TestWindowsManagedOwnerRejectsUnconfirmedResources(t *testing.T) {
	if _, err := windowsRelayCapacityOwnerFactory(nil, nil, nil,
		relayWindowsTransferredResources{}, "", "", "", nil, nil); err == nil {
		t.Fatal("unconfirmed resource transfer created managed owner")
	}
}
