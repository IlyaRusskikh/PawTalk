//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayDenyPolicyPlatformStoppedWorkerNegotiation(t *testing.T) {
	for _, downgrade := range []bool{false, true} {
		t.Run(fmt.Sprintf("downgrade=%t", downgrade), func(t *testing.T) {
			plan := testRelayDenyPolicyPlan()
			plan.Binding.Project = "pawtalk-012345abcdef"
			root := t.TempDir()
			room := filepath.Join(root, "var", "lib", "pawtalk-data", plan.Binding.Project)
			if err := os.MkdirAll(room, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(room, membershipDatabaseFile)
			store, err := openMembershipStore(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.db.Close() })
			tx, err := store.db.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if err := relaypolicy.EnsureSchema(t.Context(), tx); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			prior := relayAuthorityDatabase{db: store.db, scope: plan.Previous, maxRows: 32}
			plan.PreviousHead = testRelayAuthorityGenesis(t, &relaySessionTestFixture{store: store}, prior)
			if err := store.db.Close(); err != nil {
				t.Fatal(err)
			}
			encoded, digest := testRelayDenyPolicyRows(t, 2)
			plan.PolicyDigest = digest
			banned := fmt.Sprintf("%064x", 2)
			rows := []relayDenyPolicyRow{
				{ProfileID: fmt.Sprintf("%064x", 1), Revision: 1, ChangedAtMS: 1001},
				{ProfileID: banned, Banned: true, Revision: 2, ChangedAtMS: 1002},
			}
			scope := relaypolicy.FriendCodeScope{RelayID: plan.Binding.RelayID, GenerationID: plan.Binding.Generation}
			plan.Head, err = planRelayDenyPolicyGenesis(t.Context(), scope, plan.Head.Operation, digest, rows)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			secret := [32]byte{4, 5}
			wire, config, host, wait := startManagerDenyPolicyResetWorker(t, ctx, plan, secret, encoded, "ready", "commit")
			config.Key = hex.EncodeToString(secret[:])
			if downgrade {
				// Use a real pristine head so that the legacy worker reaches
				// the isolation receipt. The protected Host must reject it.
				config.DenyPolicy = nil
				config.Head, err = planRelayGenesis(ctx, scope, config.Head.Operation)
				if err != nil {
					t.Fatal(err)
				}
			}
			var input bytes.Buffer
			if err := json.NewEncoder(&input).Encode(config); err != nil {
				t.Fatal(err)
			}
			err = runPlatformDenyPolicyResetWorker(t, ctx, root, room, plan.Binding.Project,
				io.MultiReader(&input, wire.input), wire.output)
			hostErr := wait()
			if downgrade {
				if err == nil || !errors.Is(hostErr, errManagerDenyPolicyWorkerDenied) {
					t.Fatalf("protected transition accepted v1 isolation: Go=%v Host=%v", err, hostErr)
				}
			} else {
				if err != nil || hostErr != nil {
					t.Fatalf("platform worker refused negotiated reset: Go=%v Host=%v", err, hostErr)
				}
				proveStoppedDenyPolicyCommitState(t, host, plan, true, true)
			}
			verified, err := openMembershipStore(path)
			if err != nil {
				t.Fatal(err)
			}
			defer verified.db.Close()
			binding, want := plan.Binding, plan.Head
			if downgrade {
				binding.Generation, want = plan.Previous.GenerationID, plan.PreviousHead
			}
			if got, err := startupRelayAuthority(verified, binding).readStartupHead(ctx); err != nil || got != want {
				t.Fatalf("unexpected platform SQLite head: %#v %v", got, err)
			}
			if !downgrade {
				verification, err := verified.db.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer verification.Rollback()
				want := relaypolicy.ProfileBan{Banned: true, Revision: 2}
				if got, err := relaypolicy.ReadProfileBan(ctx, verification, banned); err != nil || got != want {
					t.Fatalf("verified Host ban was not seeded: %#v %v", got, err)
				}
			}
		})
	}
}
