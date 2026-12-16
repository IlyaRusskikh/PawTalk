//go:build !linux

package main

import "context"

func startStandaloneRelayCapacityObservation(context.Context, *membershipStore) func() {
	return func() {}
}

func startStandaloneRelayCapacityObservationWithPolicy(context.Context, *membershipStore,
	string, *standaloneRelayPolicy) func() {
	return func() {}
}
