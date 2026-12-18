//go:build windows

package main

import "testing"

func TestWindowsOrdinaryCapacityCannotPublishRelayOwnerBeforeQualification(t *testing.T) {
	options := ordinaryStandaloneRuntimeOptions(&protectedRuntime{store: &membershipStore{}},
		`C:\ProgramData\PawTalk\var\lib\pawtalk-data\pawtalk-123456789abc`, nil)
	if options.requireRelay || options.bootstrapBrokerPolicy != nil || options.startManagedCapacity != nil {
		t.Fatal("ordinary Community path selected a Relay owner from an unqualified capacity plan")
	}
}
