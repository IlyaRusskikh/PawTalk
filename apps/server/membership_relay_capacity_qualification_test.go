package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

// These are candidate session counts from V121, not an approved owner policy.
// The test exercises the real signed session runtime and its SQLite authority
// lookup. It does not simulate 25/100/500 open TCP connections or qualify RSS.
func TestRelayCandidateActiveSessionCapacity(t *testing.T) {
	for _, candidate := range []struct {
		name   string
		active int
	}{{"home", 25}, {"standard", 100}, {"extended", 500}} {
		t.Run(candidate.name, func(t *testing.T) {
			fixture := newRelaySessionTestFixture(t)
			fixture.limits.MaxActive = candidate.active
			fixture.limits.MaxPending = candidate.active
			runtime := fixture.runtime(t, nil)

			type participant struct {
				key     ed25519.PrivateKey
				claim   relaySessionClaim
				binding [32]byte
				token   string
			}
			participants := make([]participant, candidate.active+1)
			setup, err := fixture.store.db.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer setup.Rollback()
			insert, err := setup.PrepareContext(t.Context(), `INSERT INTO relay_session_test_authority
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`)
			if err != nil {
				t.Fatal(err)
			}
			for i := range participants {
				seed := sha256.Sum256([]byte(fmt.Sprintf("capacity-key-%s-%d", candidate.name, i)))
				key := ed25519.NewKeyFromSeed(seed[:])
				profileHash := sha256.Sum256([]byte(fmt.Sprintf("capacity-profile-%s-%d", candidate.name, i)))
				binding := sha256.Sum256([]byte(fmt.Sprintf("capacity-binding-%s-%d", candidate.name, i)))
				claim := relaySessionClaim{ProfileID: hex.EncodeToString(profileHash[:]),
					DeviceID:   publicKeyID(key.Public().(ed25519.PublicKey)),
					RosterHead: fixture.claim.RosterHead, Scopes: relayRequestSubmit}
				grantHash := sha256.Sum256([]byte(fmt.Sprintf("capacity-grant-%s-%d", candidate.name, i)))
				if _, err := insert.ExecContext(t.Context(), fixture.scope.RelayID, fixture.scope.GenerationID,
					claim.ProfileID, claim.DeviceID, claim.RosterHead, hex.EncodeToString(grantHash[:]),
					[]byte(key.Public().(ed25519.PublicKey)), int(relayRequestSubmit),
					fixture.now.Add(time.Hour).UnixMilli()); err != nil {
					t.Fatal(err)
				}
				participants[i] = participant{key: key, claim: claim, binding: binding}
			}
			if err := insert.Close(); err != nil {
				t.Fatal(err)
			}
			if err := setup.Commit(); err != nil {
				t.Fatal(err)
			}
			pending := make([]string, candidate.active)
			for i := 0; i < candidate.active; i++ {
				challenge, err := runtime.begin(participants[i].claim, participants[i].binding)
				if err != nil {
					t.Fatalf("pending %d begin: %v", i, err)
				}
				pending[i] = challenge.Nonce
			}
			if _, err := runtime.begin(participants[candidate.active].claim,
				participants[candidate.active].binding); !errors.Is(err, errRelaySessionCapacity) {
				t.Fatalf("pending overflow begin = %v", err)
			}
			for _, nonce := range pending {
				runtime.discardChallenge(nonce)
			}
			if len(runtime.pending) != 0 {
				t.Fatal("discard left a pending candidate challenge")
			}

			latencies := make([]time.Duration, 0, candidate.active)
			started := time.Now()
			for i := 0; i < candidate.active; i++ {
				p := &participants[i]
				attempt := time.Now()
				challenge, err := runtime.begin(p.claim, p.binding)
				if err != nil {
					t.Fatalf("session %d begin: %v", i, err)
				}
				tx := fixture.tx(t)
				p.token, err = runtime.finish(t.Context(), tx, challenge.Nonce,
					signRelaySessionTestChallenge(t, challenge, p.key), p.binding)
				_ = tx.Rollback()
				if err != nil || p.token == "" {
					t.Fatalf("session %d finish: %v", i, err)
				}
				latencies = append(latencies, time.Since(attempt))
			}
			fillElapsed := time.Since(started)
			if len(runtime.active) != candidate.active {
				t.Fatalf("active sessions = %d, want %d", len(runtime.active), candidate.active)
			}
			last := &participants[candidate.active]
			challenge, err := runtime.begin(last.claim, last.binding)
			if err != nil {
				t.Fatalf("overflow begin: %v", err)
			}
			tx := fixture.tx(t)
			last.token, err = runtime.finish(t.Context(), tx, challenge.Nonce,
				signRelaySessionTestChallenge(t, challenge, last.key), last.binding)
			_ = tx.Rollback()
			if !errors.Is(err, errRelaySessionCapacity) || last.token != "" {
				t.Fatalf("overflow finish = (%q, %v)", last.token, err)
			}
			for i := 0; i < candidate.active; i++ {
				p := &participants[i]
				tx := fixture.tx(t)
				claim, err := runtime.resolve(t.Context(), tx, p.token, p.binding, relayRequestSubmit)
				_ = tx.Rollback()
				if err != nil || claim.ProfileID != p.claim.ProfileID || claim.DeviceID != p.claim.DeviceID {
					t.Fatalf("session %d resolve = (%+v, %v)", i, claim, err)
				}
			}
			runtime.stop()
			if len(runtime.active) != 0 || len(runtime.pending) != 0 {
				t.Fatal("stop retained candidate sessions")
			}
			slices.Sort(latencies)
			t.Logf("candidate=%s active=%d fill=%s p50=%s p95=%s p99=%s",
				candidate.name, candidate.active, fillElapsed,
				latencies[len(latencies)/2], latencies[(len(latencies)*95-1)/100],
				latencies[(len(latencies)*99-1)/100])
		})
	}
}
