//go:build !linux && !windows

package main

func readRelayPressureCounters([]string) (relayPressureCounters, error) {
	return relayPressureCounters{}, errRelayResourcePressure
}
