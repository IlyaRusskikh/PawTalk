//go:build !linux && !windows

package main

func runStandaloneRelayDenyBootstrapWorker() error { return errRelayDenyPolicyWire }
