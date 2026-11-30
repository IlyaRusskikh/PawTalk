//go:build !linux

package main

import "context"

func startStandaloneRelayCheckpoint(_ context.Context, _ relayDeviceMailbox, configured *relayCheckpointWirePolicy) (func(), error) {
	if configured != nil {
		return nil, errRelayCheckpointWireDenied
	}
	return func() {}, nil
}
