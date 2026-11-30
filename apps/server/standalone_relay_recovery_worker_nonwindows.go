//go:build !windows

package main

func runWindowsRelayRecoveryVerifier([]string) error {
	return errRelayRecoveredMembershipMismatch
}
