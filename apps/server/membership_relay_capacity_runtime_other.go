//go:build !linux

package main

import "context"

func startStandaloneRelayCapacityObservation(context.Context, *membershipStore) func() {
	return func() {}
}
