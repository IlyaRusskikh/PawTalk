//go:build windows

package main

import "testing"

func managerDenyPostResetTransport(*testing.T, string, relayHostBinding, [32]byte) relayDenyPolicyTestHost {
	return relayDenyPolicyTestHost{}
}

func verifyPostResetPeerAndLoss(*testing.T, string, *relayAuthorityGate, relayDenyPolicyTestHost,
	relayHostBinding, [32]byte) {
}

func verifyPostResetPidfdRuntime(*testing.T, string, relayHostBinding, [32]byte, relayAuthorityDatabase) {
}
