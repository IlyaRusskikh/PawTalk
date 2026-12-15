//go:build linux

package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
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

// Ordinary Community startup reports a fresh F/S/C to the pinned Host process
// while the Relay remains closed. This is a prerequisite for Host decisions,
// never a substitute for the independently qualified owner/policy/broker.
// First installation uses a separate Host-witnessed schema-only migration:
// the Host attests exact live F and virgin/legacy lineage before the empty
// projection table is created. Absence of the table proves nothing.
func startStandaloneRelayCapacityObservation(ctx context.Context, store *membershipStore) func() {
	binding, _, present, err := configuredStandaloneRelayIdentity()
	if !present {
		return func() {}
	}
	if err != nil || store == nil || store.db == nil {
		log.Print("DM Relay capacity observation unavailable; Community remains active.")
		return func() {}
	}
	watchCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
		available := false
		for {
			if watchCtx.Err() != nil {
				return
			}
			client, err := loadComposeRelayCapacityNeutralClient(binding)
			if err == nil {
				err = client.ensureInitialSchema(watchCtx, store, scope)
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
