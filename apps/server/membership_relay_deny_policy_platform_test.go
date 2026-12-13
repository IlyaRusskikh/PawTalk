//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// Test-only socket server uses the same Manager dispatcher and persisted reset
// state. Unprivileged CI has to replace only the root-owned key reader; the
// root container run uses the production key reader and exact Unix peer check.
const managerDenyPostResetRuntimeFixture = `
from contextlib import nullcontext
import json
import os
from pathlib import Path
import socket
import sys
import time
from unittest.mock import patch

sys.path.insert(0, sys.argv[1])
from pawtalk_manager import config, controller, relay_deny_policy_bootstrap, release, runtime

fixture = json.loads(sys.stdin.readline())
manager = controller.Controller(Path(sys.argv[2]))
binding = fixture['binding']
key = bytes(reversed(range(32)))
key_guard = nullcontext() if os.geteuid() == 0 else patch.object(
    relay_deny_policy_bootstrap, 'read_key', return_value=key)
with patch.object(controller, 'admin', return_value=True), patch.object(config, 'secure'), patch.object(
        release, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {'sha256:' + 'a' * 64: 3}, 'windows': {'b' * 64: 3}}), key_guard:
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(fixture['path'])
    listener.listen(4)
    if 'trackedPID' in fixture:
        os.chown(fixture['path'], 0, 65532)
        os.chmod(fixture['path'], 0o660)
    print('ready', flush=True)
    if 'trackedPID' in fixture:
        process = runtime.RelayRuntimeProcess(fixture['trackedPID'])
        try:
            manager.relay_recovery.serve_runtime_process(listener, binding,
                bytes.fromhex(fixture['secret']), process)
        finally:
            process.close()
            listener.close()
    else:
        while True:
            connection, _ = listener.accept()
            manager.relay_recovery.serve_runtime_connection(connection, binding,
                bytes.fromhex(fixture['secret']), tuple(fixture['expectedPeer']))
`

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
				if err := verification.Rollback(); err != nil {
					t.Fatal(err)
				}
				if runtime.GOOS == "linux" {
					// The same persisted Manager files now authorize the real
					// Server's current SQL head and deny-policy digest.
					transport := managerDenyPostResetTransport(t, host, binding, secret)
					authority := startupRelayAuthority(verified, binding)
					if _, err := queryRelayHostObservation(ctx, binding, plan.Head, secret, time.Now, transport.observe); err == nil {
						t.Fatal("v3 Manager accepted a legacy v2 OBSERVE")
					}
					closedDiagnostic := func(exchange exchangeRelayDenyPolicy, observe exchangeRelayHostObservation) error {
						return verifyStandaloneRelayAuthorityDiagnosticV3(ctx, verified, binding, secret, time.Now, exchange, observe)
					}
					if err := closedDiagnostic(transport.exchangeDenyPolicy, transport.observe); err != nil {
						t.Fatalf("closed-only diagnostic core rejected live v3 Host socket: %v", err)
					}
					if err := closedDiagnostic(func(ctx context.Context, wire []byte) ([]byte, error) {
						reply, err := transport.exchangeDenyPolicy(ctx, wire)
						if err != nil {
							return nil, err
						}
						var altered map[string]any
						if json.Unmarshal(reply, &altered) != nil {
							t.Fatal("Manager returned malformed v3 fixture reply")
						}
						altered["mac"] = strings.Repeat("0", 64)
						return json.Marshal(altered)
					}, transport.observe); err == nil {
						t.Fatal("closed-only diagnostic core accepted a modified v3 Host reply")
					}
					missing := managerDenyPostResetMissingTransport(transport)
					if err := closedDiagnostic(missing.exchangeDenyPolicy, missing.observe); err == nil {
						t.Fatal("closed-only diagnostic core accepted an unavailable Host")
					}
					if _, err := verified.db.ExecContext(ctx,
						"UPDATE relay_admission_profile_bans SET banned=0 WHERE profile_id=?", banned); err != nil {
						t.Fatal(err)
					}
					drift := closedDiagnostic(transport.exchangeDenyPolicy, transport.observe)
					if _, err := verified.db.ExecContext(ctx,
						"UPDATE relay_admission_profile_bans SET banned=1 WHERE profile_id=?", banned); err != nil {
						t.Fatal(err)
					}
					if drift == nil {
						t.Fatal("closed-only diagnostic core accepted a v3 Host digest for different SQL policy")
					}
					limits := relaySessionLimits{MaxPending: 4, MaxActive: 4,
						ChallengeTTL: 30 * time.Second, SessionTTL: 2 * time.Minute}
					session, err := newManagedRelaySessionRuntime(verified, binding, limits, time.Now,
						func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope,
							relaySessionClaim, relayRequestScope, time.Time) (relaySessionAuthority, error) {
							return relaySessionAuthority{}, errRelaySessionDenied
						})
					if err != nil {
						t.Fatal(err)
					}
					defer session.stop()
					gate := &relayAuthorityGate{authority: authority, runtime: session, project: binding.Project,
						secret: secret, clock: time.Now}
					qualified, err := qualifyRelayDenyPolicyStartup(ctx, gate, transport, "")
					if err != nil || !qualified || gate.denyPolicy == nil {
						t.Fatalf("positive v3 restart failed: qualified=%t err=%v", qualified, err)
					}
					if _, _, err := gate.observeCurrent(ctx); err != nil {
						t.Fatalf("post-reset v3 observation failed: %v", err)
					}
					var oldGrants int
					if err := verified.db.QueryRowContext(ctx,
						"SELECT COUNT(*) FROM relay_admission_grants WHERE grant_id = 'membership-basis'").Scan(&oldGrants); err != nil || oldGrants != 0 {
						t.Fatalf("old grant survived reset: %d %v", oldGrants, err)
					}
					fresh := strings.Repeat("d", 64)
					policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
					issued := time.Now()
					if _, err := gate.change(ctx, strings.Repeat("f", 64), func(ctx context.Context, tx *sql.Tx) error {
						return relaypolicy.IssueGrant(ctx, tx, issued, policy, relaypolicy.GrantRequest{
							ID: "forbidden-after-reset", ProfileID: banned, Source: relaypolicy.OperatorGrant,
							ExpiresAt: issued.Add(time.Hour),
						})
					}); !errors.Is(err, relaypolicy.ErrRelayProfileBanned) {
						t.Fatalf("retained ban did not block a new grant: %v", err)
					}
					if _, err := gate.change(ctx, strings.Repeat("e", 64), func(ctx context.Context, tx *sql.Tx) error {
						return relaypolicy.IssueGrant(ctx, tx, issued, policy, relaypolicy.GrantRequest{
							ID: "fresh-after-reset", ProfileID: fresh, Source: relaypolicy.OperatorGrant,
							ExpiresAt: issued.Add(time.Hour),
						})
					}); err != nil {
						t.Fatalf("fresh v3 admission failed: %v", err)
					}
					var newGrants int
					if err := verified.db.QueryRowContext(ctx,
						"SELECT COUNT(*) FROM relay_admission_grants WHERE grant_id = 'fresh-after-reset'").Scan(&newGrants); err != nil || newGrants != 1 {
						t.Fatalf("fresh grant not durable: %d %v", newGrants, err)
					}
					if _, _, err := gate.observeCurrent(ctx); err != nil {
						t.Fatalf("fresh grant did not reach a clean v3 head: %v", err)
					}
					verifyPostResetPidfdRuntime(t, host, binding, secret, gate.authority)
					streamID, err := relaypolicy.DeviceMailboxBrokerStreamID(scope)
					if err != nil {
						t.Fatal(err)
					}
					budget := relaypolicy.DeviceMailboxBrokerBudget{StreamID: streamID, MaxRecords: 2,
						MaxBytes: 128 << 10, PayloadOverheadBytes: relayBrokerMinPayloadCharge,
						MarkerBytes: relayBrokerMinMarkerCharge}
					broker, err := openEmbeddedRelayBroker(ctx, t.TempDir(), scope, budget, 4096, true)
					if err != nil {
						t.Fatal(err)
					}
					defer broker.Close()
					key := relayJetStreamTestKey("post-reset exact ciphertext")
					ciphertext := []byte("synthetic post-reset opaque ciphertext")
					expires := time.Now().Add(time.Minute).Truncate(time.Millisecond)
					if err := broker.PutIfAbsent(ctx, key, ciphertext, expires); err != nil {
						t.Fatalf("new-generation JetStream publish failed: %v", err)
					}
					row, err := broker.Lookup(ctx, key)
					if err != nil || row == nil {
						t.Fatalf("new-generation JetStream record missing: %v", err)
					}
					delivery, err := broker.Get(ctx, key, row.Sequence, int64(len(ciphertext)))
					if err != nil || delivery == nil || !bytes.Equal(delivery.Ciphertext, ciphertext) {
						t.Fatalf("new-generation JetStream bytes changed: %v", err)
					}
					verifyPostResetPeerAndLoss(t, host, gate, transport, binding, secret)
				}
			}
		})
	}
}
