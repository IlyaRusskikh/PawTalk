package main

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"time"

	"golang.org/x/sys/windows"
)

// The ordinary SCM Community process is observed without changing its launch
// or startup gate. This endpoint carries no Relay authority until a separate
// capacity command handler is installed and qualified.
const windowsRelayCommunityObservationInterval = 2 * time.Second

// Enabled only with an installed, accepted Community-only bridge and the
// corresponding Server fence/receipt path in the same release candidate.
const windowsRelayCapacityCutoverLifecycleReady = false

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
	if plan.native && plan.genesis != "" {
		// A native F with unspent genesis cannot certify ordinary startup.
		// Community continues independently; no Host endpoint is published.
		return errWindowsRelayCommunityCommandsUnavailable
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
	var pinned *windowsRelayPinnedCommunitySession
	defer func() {
		if pinned != nil {
			pinned.mu.Lock()
			defer pinned.mu.Unlock()
		}
		process.close()
	}()
	host, err := newWindowsRelayCommunityHostPipe(process)
	if err != nil {
		return err
	}
	discovery, err := publishWindowsRelayCommunityDiscovery(host)
	if err != nil {
		host.close()
		return err
	}
	var worker *windowsRelayAuthorityWorker
	var session *windowsRelayCommunityAuthoritySession
	session, err = newWindowsRelayCommunityAuthoritySession(discovery.runtimeID,
		windowsRelayWorkerBinding(plan.binding), plan.genesis,
		func(call context.Context, request []byte, live func() bool) ([]byte, error) {
			if plan.native {
				return answerWindowsRelayNativeOrdinaryObservation(call, request, session.binding, session.secret, live,
					func(ctx context.Context) (windowsRelayNativeFloorView, error) {
						return inspectWindowsRelayNativeHostFloor(ctx, owner.root)
					})
			}
			if worker == nil {
				return nil, errWindowsRelayCommunityCommandsUnavailable
			}
			return worker.exchange(call, request, live)
		})
	if err != nil {
		_ = discovery.close()
		return err
	}
	defer session.clear()
	active := &windowsRelayPinnedCommunitySession{session: session, process: process, plan: plan,
		cutoverCommitted: make(chan struct{}), cutoverAttempt: make(chan struct{}),
		cutoverReadySigned: make(chan struct{}), cutoverReadyDone: make(chan struct{}),
		cutoverExchangeDone: make(chan struct{}), sessionEnded: make(chan struct{})}
	pinned = active
	defer close(active.sessionEnded)
	if !owner.publishPinnedCommunitySession(active) {
		_ = discovery.close()
		return errWindowsRelayCommunityCommandsUnavailable
	}
	defer owner.clearPinnedCommunitySession(active)
	if !plan.native {
		if err := active.pinCutoverWrapper(); err != nil {
			_ = discovery.close()
			return err
		}
		go owner.awaitCapacityOrdinaryRestart(active)
	}
	if plan.native {
		// The ordinary child can read one current native F through the exact
		// pinned session. The bounded wait only signals an exact durable rebound;
		// it grants no schema write and never opens Relay.
		user, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			_ = discovery.close()
			return errWindowsRelayCommunityCommandsUnavailable
		}
		return discovery.serve(ctx, func(call context.Context, request []byte, live func() bool) ([]byte, error) {
			return handleWindowsRelayNativeCommunityCall(call, session, request, live, owner.root,
				user.User.Sid, windowsRelayInstalledArtifactDigest(plan.imageSHA256))
		})
	}
	script, err := shippedWindowsRelayWorker(base())
	if err != nil {
		_ = discovery.close()
		return err
	}
	worker, err = startWindowsRelayAuthorityWorker(ctx, process.server, session.binding, session.secret,
		func(call context.Context, handles []string) *exec.Cmd {
			return python(call, script, append([]string{owner.root}, handles...)...)
		})
	if err != nil {
		_ = discovery.close()
		return err
	}
	defer worker.stop()
	return discovery.serveWithComplete(worker.context, func(call context.Context, request []byte, live func() bool) ([]byte, error) {
		if bytes.HasPrefix(request, []byte(`{"operation":"capacity-quiesce",`)) {
			if !windowsRelayCapacityCutoverLifecycleReady {
				return nil, errWindowsRelayCommunityCommandsUnavailable
			}
			return owner.handleLegacyCapacityQuiesce(call, active, request, live)
		}
		if bytes.Equal(request, []byte(`{"operation":"capacity-wait"}`)) {
			return session.waitWindowsRelayLegacyCapacity(call, request, live, func() (windowsRelayCapacityReadyIntent, bool) {
				intent, ready := owner.legacyCapacityReady(active)
				if ready {
					active.markCutoverReadySigned()
				}
				return intent, ready
			})
		}
		return session.handle(call, request, live)
	}, active.markCutoverExchangeDone)
}
