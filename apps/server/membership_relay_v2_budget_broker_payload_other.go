//go:build !linux && !windows

package main

// Windows must use the existing SCM-transferred broker directory handle.
// A raw path supplied to a one-shot worker is never accepted as a substitute.
func openStoppedRelayV2BrokerPayload(string, relayHostBinding) (string, func(), error) {
	return "", nil, errRelayServerAuthorityMismatch
}

func runStandaloneRelayV2BudgetBrokerWorker([]string) error { return errRelayServerAuthorityMismatch }

func runStandaloneRelayF7LeaseMarkerBrokerVerifyWorker([]string) error {
	return errRelayServerAuthorityMismatch
}
