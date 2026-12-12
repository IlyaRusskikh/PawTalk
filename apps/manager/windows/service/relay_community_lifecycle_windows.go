package main

import (
	"context"
	"errors"
	"time"
)

// The ordinary SCM Community process is observed without changing its launch
// or startup gate. This endpoint carries no Relay authority until a separate
// capacity command handler is installed and qualified.
const windowsRelayCommunityObservationInterval = 2 * time.Second

var errWindowsRelayCommunityCommandsUnavailable = errors.New("ordinary Community Host commands are not enabled")

func runWindowsRelayCommunityHostLifecycle(ctx context.Context, owner *windowsRelayResidentOwner) {
	if owner == nil {
		return
	}
	runWindowsRelayCommunityHostAttempts(ctx, windowsRelayCommunityObservationInterval,
		func(ctx context.Context) { _ = serveWindowsRelayCommunityHostSession(ctx, owner) })
}

// Attempts are serialized. A dead or replaced SCM child has no published
// endpoint while the next exact process proof is established.
func runWindowsRelayCommunityHostAttempts(ctx context.Context, interval time.Duration, attempt func(context.Context)) {
	if ctx == nil || interval <= 0 || attempt == nil {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		attempt(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func serveWindowsRelayCommunityHostSession(ctx context.Context, owner *windowsRelayResidentOwner) error {
	if owner == nil || owner.life.Err() != nil || ctx.Err() != nil {
		return errWindowsRelayCommunityProcess
	}
	observationCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	previous, err := observeRegisteredWindowsRelayJob(observationCtx, owner.root)
	cancel()
	if err != nil {
		return err
	}
	defer previous.close()
	plan, err := owner.inspectInstalledPlan(ctx)
	if err != nil {
		return err
	}
	image, err := openWindowsRelayVerifiedImage(plan.serverImage, plan.imageSHA256)
	if err != nil {
		return err
	}
	defer image.Close()
	process, err := pinWindowsRelayCommunityProcess(previous, image)
	if err != nil {
		return err
	}
	defer process.close()
	host, err := newWindowsRelayCommunityHostPipe(process)
	if err != nil {
		return err
	}
	discovery, err := publishWindowsRelayCommunityDiscovery(host)
	if err != nil {
		host.close()
		return err
	}
	return discovery.serve(ctx, func(context.Context, []byte, func() bool) ([]byte, error) {
		return nil, errWindowsRelayCommunityCommandsUnavailable
	})
}
