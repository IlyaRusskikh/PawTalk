//go:build !linux && !windows

package main

func ordinaryStandaloneRuntimeOptions(_ *protectedRuntime, _ string, _ standaloneRelayOwner) standaloneRuntimeOptions {
	return standaloneRuntimeOptions{}
}
