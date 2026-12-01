//go:build !linux

package main

import "errors"

func runStandaloneRelayWipeWorker() error {
	return errors.New("Relay wipe worker requires the Linux Host Manager")
}

func reportStandaloneRelayWipeProtocol() error { return runStandaloneRelayWipeWorker() }
