//go:build !linux

package main

import "context"

func startStandaloneRelayRuntimeStatus(context.Context, relayDeviceMailbox, *relayCheckpointWirePolicy) func() {
	return func() {}
}
