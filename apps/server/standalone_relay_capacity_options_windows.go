//go:build windows

package main

import (
	"context"
	"os"
)

func ordinaryStandaloneRuntimeOptions(runtime *protectedRuntime, room string,
	relayOwner standaloneRelayOwner) standaloneRuntimeOptions {
	if relayOwner != nil || runtime == nil || runtime.store == nil || runtime.store.db == nil ||
		os.Getenv("PAWTALK_MANAGED_STDIN") != "true" {
		return standaloneRuntimeOptions{}
	}
	if _, ok := relayWindowsOrdinaryRoot(room); !ok {
		return standaloneRuntimeOptions{}
	}
	return standaloneRuntimeOptions{startManagedCapacity: func(ctx context.Context,
		active *protectedRuntime, lifecycle *relayLifecycleHTTP, roomDir string) (func(), error) {
		if active != runtime || lifecycle == nil || !lifecycle.managed || roomDir != room {
			return nil, errRelayCapacityLifecycle
		}
		return startWindowsOrdinaryRelayAuthorityObservationWithLifecycle(ctx, runtime,
			lifecycle, room), nil
	}}
}
