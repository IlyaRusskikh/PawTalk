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
const windowsRelayCapacityCutoverLifecycleReady = true

var errWindowsRelayCommunityCommandsUnavailable = errors.New("ordinary Community Host commands are not enabled")

func runWindowsRelayCommunityHostLifecycle(ctx context.Context, owner *windowsRelayResidentOwner) {
	if owner == nil {
		return
	}
	runWindowsRelayCommunityHostAttempts(ctx, windowsRelayCommunityObservationInterval,
		func(ctx context.Context) {
			if err := serveWindowsRelayCommunityHostSession(ctx, owner); err != nil && ctx.Err() == nil {
				// The current stage is overwritten at the start of the next retry.
				// Keep the last completed refusal for the read-only status endpoint.
				owner.communityPinLastFailed.Store(owner.communityPinStage.Load())
			}
		})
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
	owner.communityPinStage.Store(1)
	previous, err := observeRegisteredWindowsRelayJobWithStage(observationCtx, owner.root, owner.communityPinStage.Store)
	cancel()
	if err != nil {
		return err
	}
	defer previous.close()
	owner.communityPinStage.Store(2)
	plan, err := owner.inspectInstalledPlanWithStage(ctx, owner.communityPinStage.Store)
	if err != nil {
		return err
	}
	if plan.native && plan.genesis != "" {
		// A native F with unspent genesis cannot certify ordinary startup.
		// Community continues independently; no Host endpoint is published.
		return errWindowsRelayCommunityCommandsUnavailable
	}
	owner.communityPinStage.Store(3)
	image, err := openWindowsRelayVerifiedImage(plan.serverImage, plan.imageSHA256)
	if err != nil {
		return err
	}
	defer image.Close()
	owner.communityPinStage.Store(4)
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
	owner.communityPinStage.Store(5)
	host, err := newWindowsRelayCommunityHostPipe(process)
	if err != nil {
		return err
	}
	owner.communityPinStage.Store(6)
	discovery, err := publishWindowsRelayCommunityDiscovery(host)
	if err != nil {
		host.close()
		return err
	}
	var worker *windowsRelayAuthorityWorker
	var session *windowsRelayCommunityAuthoritySession
	owner.communityPinStage.Store(7)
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
	session.native = plan.native
	defer session.clear()
	active := &windowsRelayPinnedCommunitySession{session: session, process: process, host: discovery.host.transport, plan: plan,
		cutoverCommitted: make(chan struct{}), cutoverAttempt: make(chan struct{}),
		cutoverReadySigned: make(chan struct{}), cutoverReadyDone: make(chan struct{}),
		cutoverExchangeDone: make(chan struct{}), sessionEnded: make(chan struct{})}
	pinned = active
	defer close(active.sessionEnded)
	owner.communityPinStage.Store(8)
	if !owner.publishPinnedCommunitySession(active) {
		_ = discovery.close()
		return errWindowsRelayCommunityCommandsUnavailable
	}
	owner.communityPinLastFailed.Store(0)
	defer owner.clearPinnedCommunitySession(active)
	if !plan.native {
		owner.communityPinStage.Store(9)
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
			if bytes.Contains(request, []byte(`"operation":"capacity-open-confirm"`)) {
				return owner.handleWindowsRelayNativeOpenConfirm(call, active, request, live,
					user.User.Sid, windowsRelayInstalledArtifactDigest(plan.imageSHA256))
			}
			if bytes.Contains(request, []byte(`"operation":"capacity-intake-pause"`)) {
				return owner.handleWindowsRelayNativeIntakePause(call, active, request, live,
					user.User.Sid, windowsRelayInstalledArtifactDigest(plan.imageSHA256))
			}
			if bytes.Contains(request, []byte(`"operation":"capacity-resources"`)) ||
				bytes.Contains(request, []byte(`"operation":"capacity-resources-claim"`)) {
				return owner.handleWindowsRelayNativeResources(call, session, request, live,
					user.User.Sid, windowsRelayInstalledArtifactDigest(plan.imageSHA256))
			}
			return handleWindowsRelayNativeCommunityCall(call, session, request, live, owner.root,
				user.User.Sid, windowsRelayInstalledArtifactDigest(plan.imageSHA256))
		})
	}
	owner.communityPinStage.Store(10)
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
	serveCtx, finish := context.WithCancel(worker.context)
	defer finish()
	return discovery.serveWithComplete(serveCtx, func(call context.Context, request []byte, live func() bool) ([]byte, error) {
		if bytes.HasPrefix(request, []byte(`{"operation":"capacity-quiesce",`)) {
			if !windowsRelayCapacityCutoverLifecycleReady {
				return nil, errWindowsRelayCommunityCommandsUnavailable
			}
			owner.capacityQuiesceStage.Store(0)
			response, err := owner.handleLegacyCapacityQuiesce(call, active, request, live)
			if err != nil {
				owner.capacityQuiesceFailed.Store(owner.capacityQuiesceStage.Load())
			} else {
				owner.capacityQuiesceFailed.Store(0)
			}
			return response, err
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
		if windowsRelayIsDenyCapability(request) && active.operatorProof.Load() != nil {
			// Operator preparation established the native Host writer boundary.
			// Quiesce must recheck the protected v3 policy there, before the old
			// Python-backed Community session is retired. The native route
			// verifies the exact signed F, policy digest and floor again.
			return session.nativeDenyPolicyCapability(call, request, live, owner.root)
		}
		return session.handle(call, request, live)
	}, func() {
		active.markCutoverExchangeDone()
		// Genesis spends a one-use Manager floor authorization. The current
		// session was pinned before that durable write, so retire it only
		// after the Server has returned a signed F observation. The next
		// lifecycle attempt qualifies and pins the updated floor and plan.
		if plan.genesis != "" && session.capacitySnapshot.Load() != nil {
			finish()
		}
	})
}
