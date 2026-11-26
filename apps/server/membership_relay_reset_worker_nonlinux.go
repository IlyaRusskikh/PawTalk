//go:build !linux

package main

func runStandaloneRelayResetWorker() error {
	return errRelayHostObservationDenied
}
