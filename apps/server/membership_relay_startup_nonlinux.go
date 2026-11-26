//go:build !linux

package main

import "context"

func verifyConfiguredStandaloneRelayAuthority(context.Context, *membershipStore, relayHostBinding) error {
	return errRelayHostObservationDenied
}
