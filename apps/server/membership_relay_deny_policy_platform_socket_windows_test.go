//go:build windows

package main

import "testing"

// The missing-socket case executes only on Linux; keep the platform-shared
// test type-correct when Windows compiles its own transport fixture.
func managerDenyPostResetMissingTransport(transport relayDenyPolicyTestHost) relayDenyPolicyTestHost {
	return transport
}

func managerDenyPostResetTransport(*testing.T, string, relayHostBinding, [32]byte) relayDenyPolicyTestHost {
	return relayDenyPolicyTestHost{}
}

func verifyPostResetPeerAndLoss(*testing.T, string, *relayAuthorityGate, relayDenyPolicyTestHost,
	relayHostBinding, [32]byte) {
}

func verifyPostResetPidfdRuntime(*testing.T, string, relayHostBinding, [32]byte, relayAuthorityDatabase) {
}
