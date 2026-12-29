//go:build !windows

package main

func runStandaloneWindowsRelayResetWorker([]string) error {
	return errRelayHostObservationDenied
}
