//go:build !windows

package main

func runStandaloneWindowsInstalledRelay([]string) error {
	return errRelayHostObservationDenied
}
