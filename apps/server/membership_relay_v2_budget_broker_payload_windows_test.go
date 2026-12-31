//go:build windows

package main

import "testing"

func TestWindowsF7BrokerWorkerRejectsUnscopedLaunch(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"0", `C:\ProgramData\PawTalk`, "bad-binding"},
		{"01", `C:\ProgramData\PawTalk`, "bad-binding"},
		{"1", `relative\root`, "bad-binding"},
	} {
		if err := runStandaloneRelayV2BudgetBrokerWorker(args); err == nil {
			t.Fatalf("unscoped F7 broker launch accepted: %q", args)
		}
	}
	if path, closeLease, err := openStoppedRelayV2BrokerPayload(`C:\room`, relayHostBinding{}); err == nil || path != "" || closeLease != nil {
		t.Fatal("direct broker path bypassed SCM-scoped handle")
	}
}
