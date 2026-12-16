//go:build !linux

package main

func ordinaryStandaloneRuntimeOptions(_ *protectedRuntime, _ string, _ standaloneRelayOwner) standaloneRuntimeOptions {
	return standaloneRuntimeOptions{}
}
