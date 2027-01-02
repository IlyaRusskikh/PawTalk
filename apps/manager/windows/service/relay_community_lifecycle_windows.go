package main

import (
	"bytes"
	"context"
	"encoding/json"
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
			// An exited READY process is retired under Host before SCM may start
			// its successor. Partial C or process evidence keeps Relay closed.
			// A damaged or ambiguous Relay recovery must not stop ordinary
			// Community observation. Relay remains closed until Host proof passes.
			_ = owner.recoverReadyStoppedSCM(ctx)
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

func serveWindowsRelayCommunityHostSession(ctx context.Context, owner *windowsRelayResidentOwner) (result error) {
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
	if plan.native {
		session.disclosure = owner.armedCommunityDisclosureBootPlan(ctx, active)
		session.disclosureIssuerKey = owner.communityDisclosureLaunchKey(ctx, active)
		session.friendDecisionIssuerKey = owner.friendDecisionLaunchKey(ctx, active)
		if session.disclosureIssuerKey != "" {
			session.disclosureMigrationID = owner.communityDisclosureMigrationForLaunch(ctx, active)
		}
	}
	pinned = active
	defer close(active.sessionEnded)
	owner.capacityRestartFStage.Store(0)
	owner.communityPinStage.Store(8)
	if !owner.publishPinnedCommunitySession(active) {
		_ = discovery.close()
		return errWindowsRelayCommunityCommandsUnavailable
	}
	owner.communityPinLastFailed.Store(0)
	owner.communityPinExitReason.Store(0)
	defer owner.clearPinnedCommunitySession(active)
	defer func() {
		reason := discovery.host.lossReason.Load()
		if reason == 0 {
			reason = process.liveReason()
		}
		if reason == 0 && ctx.Err() != nil {
			reason = 101
		} else if reason == 0 {
			reason = 100 // Host pipe ended while the pinned process was still verified.
		}
		owner.communityPinExitReason.Store(reason)
	}()
	if plan.native {
		go owner.runLiveAuthorityCapacityReconciler(active)
	}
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
			if bytes.HasPrefix(request, []byte(`{"operation":"relay-v2-budget-live-read-v8",`)) {
				return owner.handleWindowsRelayV2BudgetLiveRead(call, active, request, live)
			}
			if windowsRelayF7LeaseMarkerStartupQualified &&
				bytes.HasPrefix(request, []byte(`{"operation":"relay-v2-broker-status-begin-v1",`)) {
				return owner.handleWindowsRelayV2BrokerStatusBegin(call, active, request, live)
			}
			if windowsRelayF7LeaseMarkerStartupQualified &&
				bytes.HasPrefix(request, []byte(`{"operation":"relay-v2-broker-status-finish-v1",`)) {
				return owner.handleWindowsRelayV2BrokerStatusFinish(call, active, request, live)
			}
			if bytes.HasPrefix(request, []byte(`{"operation":"friend-decision-holder-lease-v7",`)) {
				return owner.handleFriendDecisionHolderLeaseHost(call, active, request, live)
			}
			if bytes.HasPrefix(request, []byte(`{"operation":"friend-event-fence-host-read-begin-v7",`)) {
				if !windowsFriendEventFenceHostReadQualified {
					return nil, errWindowsFriendEventFence
				}
				return owner.handleWindowsFriendEventFenceBegin(call, active, request, live)
			}
			if bytes.HasPrefix(request, []byte(`{"operation":"friend-event-fence-host-read-finish-v7",`)) {
				if !windowsFriendEventFenceHostReadQualified {
					return nil, errWindowsFriendEventFence
				}
				return owner.handleWindowsFriendEventFenceFinish(call, active, request, live)
			}
			if windowsFriendDecisionObserveOperation(request) {
				return owner.handleFriendDecisionObserveHost(call, active, request, live)
			}
			if bytes.HasPrefix(request, []byte(`{"operation":"community-disclosure",`)) {
				return owner.handleCommunityDisclosureHost(call, active, request, live)
			}
			if bytes.Contains(request, []byte(`"operation":"capacity-restart-f-confirm"`)) {
				return owner.handleWindowsRelayNativeRestartFConfirm(call, active, request, live, user.User.Sid)
			}
			if bytes.Contains(request, []byte(`"operation":"capacity-restart-f"`)) {
				return owner.handleWindowsRelayNativeRestartF(call, active, request, live, user.User.Sid)
			}
			if bytes.Contains(request, []byte(`"operation":"capacity-open-confirm"`)) {
				var confirm struct {
					CommandRevision string `json:"commandRevision"`
				}
				if json.Unmarshal(request, &confirm) != nil {
					return nil, errWindowsRelayCapacityOpenConfirm
				}
				revision, valid := windowsRelayCapacityRecordDecimal(confirm.CommandRevision, true)
				if valid && revision >= 4 && revision%2 == 0 {
					return owner.handleWindowsRelayNativeSuccessorOpenConfirm(call, active, request, live,
						user.User.Sid, windowsRelayInstalledArtifactDigest(plan.imageSHA256))
				}
				return owner.handleWindowsRelayNativeOpenConfirm(call, active, request, live,
					user.User.Sid, windowsRelayInstalledArtifactDigest(plan.imageSHA256))
			}
			if bytes.Contains(request, []byte(`"operation":"capacity-intake-pause"`)) {
				return owner.handleWindowsRelayNativeIntakePause(call, active, request, live,
					user.User.Sid, windowsRelayInstalledArtifactDigest(plan.imageSHA256))
			}
			if bytes.Contains(request, []byte(`"operation":"capacity-restart-resources"`)) ||
				bytes.Contains(request, []byte(`"operation":"capacity-restart-resources-claim"`)) {
				return owner.handleWindowsRelayNativeRestartResources(call, active, request, live, user.User.Sid)
			}
			if bytes.Contains(request, []byte(`"operation":"capacity-resources"`)) ||
				bytes.Contains(request, []byte(`"operation":"capacity-resources-claim"`)) {
				return owner.handleWindowsRelayNativeResources(call, session, request, live,
					user.User.Sid, windowsRelayInstalledArtifactDigest(plan.imageSHA256))
			}
			return handleWindowsRelayNativeCommunityCall(call, session, request, live, owner.root,
				user.User.Sid, windowsRelayInstalledArtifactDigest(plan.imageSHA256), active)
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
