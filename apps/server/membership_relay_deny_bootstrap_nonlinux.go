//go:build !linux

package main

func runStandaloneRelayDenyBootstrapWorker() error { return errRelayDenyPolicyWire }
