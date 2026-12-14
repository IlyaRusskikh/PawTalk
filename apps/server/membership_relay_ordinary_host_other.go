//go:build !windows

package main

import "context"

func startWindowsOrdinaryRelayAuthorityObservation(context.Context, *membershipStore, string) func() {
	return func() {}
}
