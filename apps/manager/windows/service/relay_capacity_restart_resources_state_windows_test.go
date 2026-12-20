//go:build windows

package main

import (
	"strings"
	"testing"
)

func TestWindowsRelayRestartResourceIntentIsDistinctAndOneUse(t *testing.T) {
	lease, _, _, _, owner := testWindowsRelayCapacityCommittedSchema(t)
	runtime := strings.Repeat("e", 64)
	binding := windowsRelayWorkerBinding{Project: "pawtalk-123456789abc",
		RelayID: strings.Repeat("a", 64), Generation: strings.Repeat("b", 64)}
	request := windowsRelayRestartResourcesRequest{Operation: "capacity-restart-resources",
		Nonce: strings.Repeat("1", 64), RuntimeInstanceID: runtime,
		SessionNonce: strings.Repeat("2", 64), RestartIntentDigest: strings.Repeat("3", 64),
		PlanDigest: strings.Repeat("4", 64)}
	f := windowsRelaySchemaObservation{state: "POPULATED", revision: "2",
		operation: strings.Repeat("5", 64), digest: strings.Repeat("6", 64)}
	stateBinding, closed := strings.Repeat("7", 64), strings.Repeat("8", 64)
	if err := writeWindowsRelayRestartResourcesIntent(lease, owner, request, binding,
		stateBinding, closed, f, 1234); err != nil {
		t.Fatal(err)
	}
	if !windowsRelayRestartResourcesIntentMatches(lease, owner, request, binding,
		stateBinding, closed, f, 1234, "") ||
		windowsRelayRestartResourcesIntentMatches(lease, owner, request, binding,
			stateBinding, strings.Repeat("0", 64), f, 1234, "") ||
		windowsRelayRestartResourcesIntentMatches(lease, owner, request, binding,
			stateBinding, closed, f, 1235, "") {
		t.Fatal("successor intent did not bind C and the exact process")
	}
	_, first, _ := windowsRelayResourcesIntentPath(lease.control, runtime)
	_, successor, ok := windowsRelayRestartResourcesIntentPath(lease.control, runtime)
	if !ok || first == successor {
		t.Fatal("successor reused first-generation resource intent")
	}
	if err := writeWindowsRelayRestartResourcesIntent(lease, owner, request, binding,
		stateBinding, closed, f, 1234); err == nil {
		t.Fatal("second successor offer overwrote durable intent")
	}
	if err := writeWindowsRelayRestartResourcesClaim(lease, owner, runtime, strings.Repeat("9", 64)); err != nil {
		t.Fatal(err)
	}
	if !windowsRelayRestartResourcesIntentMatches(lease, owner, request, binding,
		stateBinding, closed, f, 1234, strings.Repeat("9", 64)) ||
		windowsRelayRestartResourcesIntentMatches(lease, owner, request, binding,
			stateBinding, closed, f, 1234, strings.Repeat("a", 64)) {
		t.Fatal("successor claim accepted an unrelated offer digest")
	}
	if err := writeWindowsRelayRestartResourcesClaim(lease, owner, runtime, strings.Repeat("9", 64)); err != nil {
		t.Fatal("exact claim retry rejected: ", err)
	}
	if err := writeWindowsRelayRestartResourcesClaim(lease, owner, runtime, strings.Repeat("a", 64)); err == nil {
		t.Fatal("foreign claim reused successor intent")
	}
}

func TestWindowsRelayRestartResourceWireDomainsAreIsolated(t *testing.T) {
	var secret [32]byte
	secret[0] = 1
	request := map[string]any{
		"operation": "capacity-restart-resources", "nonce": strings.Repeat("1", 64),
		"runtimeInstanceID": strings.Repeat("2", 64), "sessionNonce": strings.Repeat("3", 64),
		"restartIntentDigest": strings.Repeat("4", 64), "planDigest": strings.Repeat("5", 64),
	}
	wire, err := windowsRelayResourcesSign(request, secret, windowsRelayRestartResourcesRequestDomain)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := windowsRelayResourcesVerify(wire, secret, windowsRelayRestartResourcesRequestDomain, 7); !ok {
		t.Fatal("exact successor request did not verify")
	}
	for _, domain := range []string{windowsRelayResourcesRequestDomain, windowsRelayRestartResourcesClaimDomain} {
		if _, ok := windowsRelayResourcesVerify(wire, secret, domain, 7); ok {
			t.Fatal("successor request crossed wire domain", domain)
		}
	}
	if _, ok := windowsRelayResourcesVerify(wire, secret, windowsRelayRestartResourcesRequestDomain, 6); ok {
		t.Fatal("incomplete successor request verified")
	}
}
