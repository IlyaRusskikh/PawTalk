//go:build linux

package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"strconv"
	"syscall"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayCapacityRuntimeDomain = "pawtalk/relay-capacity/runtime-instance/v1\n"
	relayCapacitySessionDomain = "pawtalk/relay-capacity/session-nonce/v1\n"
)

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
		for {
			if watchCtx.Err() != nil {
				return
			}
			client, err := loadComposeRelayCapacityNeutralClient(binding)
			if err == nil {
				err = client.ensureInitialSchema(watchCtx, store, scope)
				if err == nil && base != nil && !budgetsPinned {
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
	return func(ctx context.Context, runtime *protectedRuntime, lifecycle *relayLifecycleHTTP, roomDir string) (func(), error) {
		binding, genesis, present, err := configuredStandaloneRelayIdentity()
		if err != nil || !present || genesis != "" || runtime == nil || runtime.store == nil ||
			lifecycle == nil || !lifecycle.managed || base.openEmbeddedPayload != nil ||
			base.queue.DeviceBrokerBudget == nil || !base.embeddedBroker || base.volatileBroker {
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
		scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
		host, err := newRelayCapacityObservedHost(neutral, runtime.store, scope)
		if err != nil {
			clear(secret[:])
			clear(neutral.key[:])
			return nil, errRelayCapacityLifecycle
		}
		policy := copyRelayCapacityOwnerPolicy(base)
		policy.openEmbeddedPayload = func(scope relaypolicy.FriendCodeScope) (standaloneRelayEmbeddedPayload, error) {
			return openLinuxStandaloneRelayPayload(roomDir, scope)
		}
		qualify := func(_ context.Context, command *relayCapacityCommand, proof *relayCapacityProofContent, f relayHostAuthorityHead) error {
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
		workerCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			if err := driver.run(workerCtx, relayCapacityObservationInterval); err != nil && workerCtx.Err() == nil {
				log.Print("DM Relay managed Host capacity lost; Relay is closed.")
			}
		}()
		return func() { cancel(); <-done; clear(secret[:]); clear(neutral.key[:]) }, nil
	}
}
