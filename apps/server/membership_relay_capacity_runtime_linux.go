//go:build linux

package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayCapacityRuntimeDomain = "pawtalk/relay-capacity/runtime-instance/v1\n"
	relayCapacitySessionDomain = "pawtalk/relay-capacity/session-nonce/v1\n"
)

func selectedF8LiveBrokerExchange(protocol int, limits *relaypolicy.OpaqueFriendLimits,
	exchange exchangeRelayV2BrokerStatus) exchangeRelayV2BrokerStatus {
	if protocol != 8 || limits == nil || exchange == nil ||
		!relayF8IssuerQAQualified || !relayStockCommonCommunityNativeQualified {
		return nil
	}
	return exchange
}

// The neutral session is bound to the exact Compose launch and its short-lived
// transport key. Neither identifier is an authority or capacity grant.
func relayCapacityRuntimeIDs(binding relayHostBinding, key [32]byte) (string, string, error) {
	if !binding.valid() || key == [32]byte{} {
		return "", "", errRelayCapacityNeutral
	}
	canonical, err := json.Marshal(binding)
	if err != nil {
		return "", "", errRelayCapacityNeutral
	}
	runtime := sha256.Sum256(append([]byte(relayCapacityRuntimeDomain), canonical...))
	sessionMAC := hmac.New(sha256.New, key[:])
	_, _ = sessionMAC.Write([]byte(relayCapacitySessionDomain))
	_, _ = sessionMAC.Write(canonical)
	return hex.EncodeToString(runtime[:]), hex.EncodeToString(sessionMAC.Sum(nil)), nil
}

// Compose mounts this Host-owned endpoint read-only into the exact non-root
// Server process. The generic loader remains available for isolated fixtures;
// only this stricter path is eligible for ordinary installed startup.
func loadComposeRelayCapacityNeutralClient(binding relayHostBinding) (*relayCapacityNeutralClient, error) {
	dir, err := openRelayComposeHostDirectory(relayCapacityNeutralMount)
	if err != nil {
		return nil, errRelayCapacityNeutral
	}
	defer syscall.Close(dir)
	socket, key, err := readRelayCapacityNeutralMount(relayCapacityNeutralMount)
	if err != nil {
		return nil, errRelayCapacityNeutral
	}
	defer clear(key[:])
	runtime, session, err := relayCapacityRuntimeIDs(binding, key)
	if err != nil {
		return nil, err
	}
	client, err := newRelayCapacityNeutralClient(socket, key, runtime, session)
	if err != nil {
		return nil, err
	}
	client.composeHost = true
	return client, nil
}

// A checkpoint must see a fresh Host attestation for the exact live process.
// The checkpoint worker separately checks local paused ingress under its
// effect fence; neither observation can substitute for the other.
func installedRelayCapacityRequirePaused(client *relayCapacityNeutralClient, store *membershipStore,
	scope relaypolicy.FriendCodeScope, expected relayHostBinding) func(relayHostBinding) error {
	return func(binding relayHostBinding) error {
		if binding != expected || client == nil || store == nil {
			return errRelayCapacityLifecycle
		}
		fresh, err := loadComposeRelayCapacityNeutralClient(binding)
		if err != nil || fresh.runtime != client.runtime || fresh.session != client.session {
			if fresh != nil {
				clear(fresh.key[:])
			}
			return errRelayCapacityLifecycle
		}
		defer clear(fresh.key[:])
		ctx, cancel := context.WithTimeout(context.Background(), relayCapacityNeutralCallLimit)
		defer cancel()
		command, err := fresh.poll(ctx)
		if err != nil || command == nil || relayCapacityString(command.record, "desiredState") != "OPEN" {
			return errRelayCapacityLifecycle
		}
		nonce, observation, err := fresh.currentObservation(ctx, store, scope)
		if err != nil || fresh.getIntakePause(ctx, command, nonce, observation) != nil {
			return errRelayCapacityLifecycle
		}
		return nil
	}
}

// Select the managed owner only for a complete, process-bound Host launch.
// Invalid or absent Relay configuration leaves the existing Community server
// running with its Relay closed; no default budget or policy is synthesized.
func ordinaryStandaloneRuntimeOptions(runtime *protectedRuntime, _ string, relayOwner standaloneRelayOwner) standaloneRuntimeOptions {
	if relayOwner != nil || runtime == nil || runtime.store == nil {
		return standaloneRuntimeOptions{}
	}
	binding, genesis, present, err := configuredStandaloneRelayIdentity()
	if !present {
		return standaloneRuntimeOptions{}
	}
	if err != nil || genesis != "" {
		log.Print("DM Relay installed binding unavailable; Community remains active.")
		return standaloneRuntimeOptions{}
	}
	client, err := loadComposeRelayCapacityNeutralClient(binding)
	if err != nil {
		log.Print("DM Relay Host capacity endpoint unavailable; Community remains active.")
		return standaloneRuntimeOptions{}
	}
	defer clear(client.key[:])
	launch, err := readRelayCapacityLaunchPlan(relayCapacityNeutralMount, binding.RelayID, binding.Generation,
		client.runtime, client.session)
	checkpointBinding := os.Getenv(relayComposeCheckpointBinding)
	if err != nil || !relayCapacityHex(checkpointBinding, false) {
		log.Print("DM Relay exact operator plan unavailable; Community remains active.")
		return standaloneRuntimeOptions{}
	}
	scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
	policy, err := relayCapacityOperatorPolicy(scope, launch, relayCapacityOperatorCapabilities{
		checkpointBinding: checkpointBinding,
		requirePaused:     installedRelayCapacityRequirePaused(client, runtime.store, scope, binding),
	})
	if err != nil {
		log.Print("DM Relay exact operator plan rejected; Community remains active.")
		return standaloneRuntimeOptions{}
	}
	starter, err := installedRelayCapacityPlanStarter(launch, checkpointBinding)
	if err != nil {
		log.Print("DM Relay managed owner unavailable; Community remains active.")
		return standaloneRuntimeOptions{}
	}
	return standaloneRuntimeOptions{bootstrapBrokerPolicy: &policy,
		startManagedCapacity: starter}
}

const (
	relayCapacityObservationInterval = 2 * time.Second
	relayCapacityObservationRetry    = time.Second
)

// Ordinary Community startup reports fresh F/budget/S/C to the pinned Host
// process while the Relay remains closed. An explicitly supplied installed
// policy first pins the broker budgets through Host v3. This is a prerequisite
// for Host decisions, never a substitute for the qualified owner and S/C.
// First installation uses a separate Host-witnessed schema-only migration:
// the Host attests exact live F and virgin/legacy lineage before the empty
// projection table is created. Absence of the table proves nothing.
func startStandaloneRelayCapacityObservation(ctx context.Context, store *membershipStore) func() {
	return startStandaloneRelayCapacityObservationWithPolicy(ctx, store, "", nil)
}

func startStandaloneRelayCapacityObservationWithPolicy(ctx context.Context, store *membershipStore,
	roomDir string, configured *standaloneRelayPolicy) func() {
	binding, genesis, present, err := configuredStandaloneRelayIdentity()
	if !present {
		return func() {}
	}
	if err != nil || store == nil || store.db == nil || configured != nil && genesis != "" {
		log.Print("DM Relay capacity observation unavailable; Community remains active.")
		return func() {}
	}
	watchCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	var base *standaloneRelayPolicy
	if configured != nil {
		copy := copyRelayCapacityOwnerPolicy(*configured)
		base = &copy
	}
	go func() {
		defer close(done)
		scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
		available := false
		budgetsPinned := false
		reportedUnavailable := false
		for {
			if watchCtx.Err() != nil {
				return
			}
			client, err := loadComposeRelayCapacityNeutralClient(binding)
			if err == nil {
				err = client.ensureInitialSchema(watchCtx, store, scope)
				renewed := false
				if err == nil && base != nil && !budgetsPinned {
					var permit *relayCapacityRestartPermit
					permit, err = client.getRestartF(watchCtx, store, scope)
					if err == nil && permit != nil && permit.phase == "INTENT" {
						transport, secret, hostErr := newRelayComposeHostTransport(relayComposeAuthorityDirectory)
						if hostErr == nil {
							hostErr = renewInstalledRelayCoverage(watchCtx, store, binding,
								secret, transport, *base, permit)
						}
						clear(secret[:])
						err = hostErr
						renewed = err == nil
					}
				}
				if err == nil && base != nil && !budgetsPinned && !renewed {
					transport, secret, hostErr := newRelayComposeHostTransport(relayComposeAuthorityDirectory)
					if hostErr == nil && base.openEmbeddedPayload != nil {
						hostErr = errRelayCapacityLifecycle
					}
					if hostErr == nil {
						plan := copyRelayCapacityOwnerPolicy(*base)
						plan.openEmbeddedPayload = func(scope relaypolicy.FriendCodeScope) (standaloneRelayEmbeddedPayload, error) {
							return openLinuxStandaloneRelayPayload(roomDir, scope)
						}
						hostErr = bootstrapInstalledRelayBrokerBudgets(watchCtx, store, binding, secret, transport, plan)
						if hostErr == nil {
							budgetsPinned = true
						}
					}
					clear(secret[:])
					err = hostErr
				}
				if err == nil {
					err = client.observeCurrent(watchCtx, store, scope)
				}
				clear(client.key[:])
			}
			if err != nil && available && watchCtx.Err() == nil {
				log.Print("DM Relay capacity observation lost; Relay remains closed.")
			}
			if err != nil && !reportedUnavailable && watchCtx.Err() == nil {
				log.Printf("DM Relay capacity observation unavailable: %v; Community remains active.", err)
				reportedUnavailable = true
			} else if err == nil {
				reportedUnavailable = false
			}
			available = err == nil
			interval := relayCapacityObservationInterval
			if !available {
				interval = relayCapacityObservationRetry
			}
			timer := time.NewTimer(interval)
			select {
			case <-watchCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}()
	return func() { cancel(); <-done }
}

// installedRelayCapacityStarter is an opt-in composition for a separately
// qualified installed launch policy. The ordinary entry point supplies no
// such policy. Its first S/C transition requires the Host's witnessed intent;
// a missing file cannot create a broker budget or Host capacity authority.
func installedRelayCapacityStarter(base standaloneRelayPolicy) func(context.Context, *protectedRuntime, *relayLifecycleHTTP, string) (func(), error) {
	return installedRelayCapacityStarterWithPlan(base, nil, "")
}

// The installed composition derives every policy number from the process-bound
// operator plan and verifies the same choice against a fresh Host response at
// each OPEN/retain transition. The legacy constructor above is test-only.

func installedRelayCapacityPlanStarter(launch *relayCapacityLaunchPlan, checkpointBinding string) (func(context.Context, *protectedRuntime, *relayLifecycleHTTP, string) (func(), error), error) {
	if launch == nil || !relayCapacityHex(checkpointBinding, false) ||
		validateRelayCapacityOperatorPlan(launch.plan, launch.limits) != nil {
		return nil, errRelayCapacityLifecycle
	}
	return installedRelayCapacityStarterWithPlan(standaloneRelayPolicy{}, launch, checkpointBinding), nil
}

func installedRelayCapacityStarterWithPlan(base standaloneRelayPolicy, launch *relayCapacityLaunchPlan, checkpointBinding string) func(context.Context, *protectedRuntime, *relayLifecycleHTTP, string) (func(), error) {
	return func(ctx context.Context, runtime *protectedRuntime, lifecycle *relayLifecycleHTTP, roomDir string) (func(), error) {
		binding, genesis, present, err := configuredStandaloneRelayIdentity()
		if err != nil || !present || genesis != "" || runtime == nil || runtime.store == nil ||
			lifecycle == nil || !lifecycle.managed {
			return nil, errRelayCapacityLifecycle
		}
		transport, secret, err := newRelayComposeHostTransport(relayComposeAuthorityDirectory)
		if err != nil {
			return nil, errRelayCapacityLifecycle
		}
		neutral, err := loadComposeRelayCapacityNeutralClient(binding)
		if err != nil {
			clear(secret[:])
			return nil, errRelayCapacityLifecycle
		}
		if launch != nil && (neutral.runtime != launch.runtime || neutral.session != launch.session) {
			clear(secret[:])
			clear(neutral.key[:])
			return nil, errRelayCapacityLifecycle
		}
		if launch != nil {
			scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
			base, err = relayCapacityOperatorPolicy(scope, launch, relayCapacityOperatorCapabilities{
				checkpointBinding: checkpointBinding,
				requirePaused:     installedRelayCapacityRequirePaused(neutral, runtime.store, scope, binding),
			})
		}
		if err != nil || base.openEmbeddedPayload != nil || base.queue.DeviceBrokerBudget == nil ||
			!base.embeddedBroker || base.volatileBroker {
			clear(secret[:])
			clear(neutral.key[:])
			return nil, errRelayCapacityLifecycle
		}
		scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
		host, err := newRelayCapacityObservedHost(neutral, runtime.store, scope)
		if err != nil {
			clear(secret[:])
			clear(neutral.key[:])
			return nil, errRelayCapacityLifecycle
		}
		policy := copyRelayCapacityOwnerPolicy(base)
		if relayF8IssuerQAQualified && relayStockCommonCommunityNativeQualified && policy.preaccept != nil {
			if installed, checkErr := selectStartupRelayAuthority(ctx, runtime.store, binding); checkErr == nil &&
				installed.protocol == 8 {
				policy.f8V2LiveExchange = selectedF8LiveBrokerExchange(installed.protocol,
					policy.preaccept, transport.exchangeCommunityDisclosureHost)
			}
		}
		policy.openEmbeddedPayload = func(scope relaypolicy.FriendCodeScope) (standaloneRelayEmbeddedPayload, error) {
			return openLinuxStandaloneRelayPayload(roomDir, scope)
		}
		qualify := func(queryCtx context.Context, command *relayCapacityCommand, proof *relayCapacityProofContent, f relayHostAuthorityHead) error {
			if command == nil || !f.valid() || relayCapacityString(command.record, "relayID") != scope.RelayID ||
				relayCapacityString(command.record, "relayGeneration") != scope.GenerationID ||
				relayCapacityString(command.record, "hostAuthorityHead") != f.Digest {
				return errRelayCapacityLifecycle
			}
			if proof != nil {
				if relayCapacityString(proof.record, "currentFHead") != f.Digest ||
					relayCapacityString(proof.record, "currentFOperation") != f.Operation ||
					relayCapacityString(proof.record, "currentFRevision") != strconv.FormatInt(f.Revision, 10) {
					return errRelayCapacityLifecycle
				}
				if _, err := relayCapacitySnapshotFromPolicy(proof.record); err != nil {
					return errRelayCapacityLifecycle
				}
				if launch != nil {
					nonce, observation, err := neutral.currentObservation(queryCtx, runtime.store, scope)
					if err != nil {
						return errRelayCapacityLifecycle
					}
					observedF, ok := observation["f"].(map[string]any)
					if !ok || relayCapacityString(observedF, "digest") != f.Digest ||
						relayCapacityString(observedF, "operation") != f.Operation ||
						relayCapacityString(observedF, "revision") != strconv.FormatInt(f.Revision, 10) {
						return errRelayCapacityLifecycle
					}
					hostPlan, err := neutral.getOperatorPlan(queryCtx, command, proof, nonce, observation)
					if err != nil || !launch.matchesHost(proof, hostPlan) {
						return errRelayCapacityLifecycle
					}
					budget, err := relayCapacityTypingBudgetFromPlan(hostPlan, proof.limits)
					if err != nil {
						return errRelayCapacityLifecycle
					}
					proof.typing = &budget
				}
			}
			return nil
		}
		driver, err := newQualifiedRelayCapacityManagedDriver(host, lifecycle, runtime, scope, roomDir,
			time.Now, qualify, binding, genesis, secret, transport, policy)
		if err != nil {
			clear(secret[:])
			clear(neutral.key[:])
			return nil, errRelayCapacityLifecycle
		}
		// B38 genesis can advance F. Complete its guarded Host activation
		// before polling any capacity OPEN so it cannot invalidate a pending
		// capacity proof. Its writer guard belongs to this Community runtime,
		// not to one Relay owner that may drain and reopen on later F changes.
		var disclosureServing atomic.Bool
		disclosureServing.Store(true)
		disclosureProbe := &communityDisclosureGuardProbe{live: func() bool {
			return disclosureServing.Load() && ctx.Err() == nil
		}, closeCapacityAdmission: lifecycle.closeManagedAdmissionForAuthorityTransition}
		attachDisclosure, closeDisclosure := startLinuxCommunityDisclosureGuard(ctx, runtime.store,
			binding, secret, transport.exchangeCommunityDisclosureHost, disclosureProbe)
		// The capacity owner opens after the neutral process has already started.
		// Attach only the already-qualified issuer to the exact mailbox. This
		// callback must never commit F or alter the capacity OPEN in flight.
		originalOwner := driver.ownerForSnapshot
		driver.ownerForSnapshot = func(snapshot relayCapacitySnapshot) (standaloneRelayOwner, error) {
			owner, err := originalOwner(snapshot)
			if err != nil || owner == nil {
				return owner, err
			}
			return func(openCtx context.Context, writer *membershipStore, dir string) (*relayMailboxHTTPHandler, func(), error) {
				handler, release, openErr := owner(openCtx, writer, dir)
				if openErr != nil || handler == nil {
					return handler, release, openErr
				}
				handler.mailbox.communityDisclosureProbe = disclosureProbe
				if handler.mailbox.gate != nil {
					handler.mailbox.gate.closeCapacityAdmission = lifecycle.closeManagedAdmissionForAuthorityTransition
				}
				if attachDisclosure != nil {
					attachDisclosure(handler)
					if err := attachQualifiedLinuxF8Issuer(openCtx, writer, binding, secret,
						transport.exchangeCommunityDisclosureHost, handler, true); err != nil &&
						handler.mailbox.gate != nil && handler.mailbox.gate.authority.protocol == 8 {
						log.Printf("F8 Host issuer unavailable: %v", err)
					}
				}
				return handler, release, nil
			}, nil
		}
		workerCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			if err := driver.run(workerCtx, relayCapacityObservationInterval); err != nil && workerCtx.Err() == nil {
				log.Print("DM Relay managed Host capacity lost; Relay is closed.")
			}
		}()
		return func() {
			disclosureServing.Store(false)
			cancel()
			<-done
			if closeDisclosure != nil {
				closeDisclosure()
			}
			clear(secret[:])
			clear(neutral.key[:])
		}, nil
	}
}
