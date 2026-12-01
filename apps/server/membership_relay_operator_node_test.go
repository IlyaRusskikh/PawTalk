//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestProtectedRelayOperatorMembershipClientHTTPS(t *testing.T) {
	executable := os.Getenv("PAWTALK_TEST_RELAY_OPERATOR_ELECTRON")
	if executable == "" {
		var err error
		executable, err = exec.LookPath("node")
		if err != nil {
			t.Skip("Node is required for the Windows Client wire check")
		}
	}
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	fixture.advance = 0
	gate, runtime := fixture.gate, fixture.runtime
	admission := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
	gate.operatorAccess = &admission
	gate.operations = newRelayOperations(fixture.clock)
	issuedAt := fixture.clock
	profileKey := newTestMemberSigner(33)
	rosterProof := signTestRelayRoster(t, profileKey.root, profileKey.device, verifiedRelayRoster{}, issuedAt)
	profileID := verifiedTestRelayRoster(t, rosterProof).profileID
	grant := relaypolicy.GrantRequest{ID: "operator-fixture-grant", ProfileID: profileID,
		Source: relaypolicy.OperatorGrant, ExpiresAt: issuedAt.Add(time.Hour)}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if _, err := gate.change(ctx, strings.Repeat("2", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.IssueGrant(ctx, tx, issuedAt.Add(-time.Minute), admission, grant)
	}); err != nil {
		t.Fatal(err)
	}
	newEndpoint := func() (string, string, string) {
		mailbox := newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: gate, admissionCapacity: &admission.Capacity}, 2).(*relayMailboxHTTPHandler)
		server, certificate := newRelayAttachmentHTTPTestServer(t, protectedStandaloneHTTPHandler(runtime, config{}, nil, mailbox))
		fingerprint := sha256.Sum256(certificate.Certificate[0])
		cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})
		return server.URL, string(cert), hex.EncodeToString(fingerprint[:])
	}
	base, certificate, fingerprint := newEndpoint()
	input := map[string]any{
		"base": base, "certificate": certificate, "fingerprint": fingerprint,
		"serverId": runtime.serverID, "cutoverDigest": runtime.cutoverDigest, "profileId": grant.ProfileID, "grantId": grant.ID,
		"beforeMs": grant.ExpiresAt.UnixMilli(), "afterMs": grant.ExpiresAt.Add(-time.Minute).UnixMilli(),
		"fixtureDirectory": t.TempDir(), "credentials": map[string]string{
			"root": hex.EncodeToString(fixture.communityKey.root.Seed()), "device": hex.EncodeToString(fixture.communityKey.device.Seed()),
		},
	}
	script := filepath.Join("..", "client", "windows", "tests", "protected-relay-operator-https.cjs")
	invoke := func(mode string) {
		t.Helper()
		input["mode"] = mode
		input["clockMs"] = fixture.clock.UnixMilli()
		payload, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		command := exec.CommandContext(ctx, executable, script)
		command.Stdin = bytes.NewReader(payload)
		result, err := command.CombinedOutput()
		if err != nil || !bytes.Contains(result, []byte("PASS Relay operator protected HTTPS "+mode)) {
			t.Fatalf("Client %s failed: %v\n%s", mode, err, result)
		}
		t.Log(strings.TrimSpace(string(result)))
	}
	invoke("denied")
	assign := func(operation string, expected int64, scopes relaypolicy.RelayOperatorScopes) {
		t.Helper()
		if _, err := gate.change(ctx, strings.Repeat(operation, 64), func(ctx context.Context, tx *sql.Tx) error {
			if err := relaypolicy.EnsureRelayOperatorSchema(ctx, tx); err != nil {
				return err
			}
			binding, err := runtime.store.relayOperatorBinding(ctx, tx, fixture.scope, fixture.member.DeviceID)
			if err != nil {
				return err
			}
			_, _, err = relaypolicy.SetRelayOperatorScopes(ctx, tx, binding, expected, scopes)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	assign("3", 0, relaypolicy.RelayOperatorView)
	gate.resourcePressure = &relayPressureState{}
	disk := relayRuntimeDiskObservation{ObservedAtMS: fixture.clock.UnixMilli(), ExpiresAtMS: fixture.clock.Add(10 * time.Second).UnixMilli(),
		FreeBytes: 15, Minimum: 20, Recovery: 40}
	gate.resourcePressure.disk.Store(&disk)
	invoke("observe-view")
	gate.resourcePressure = nil
	assign("4", 1, relaypolicy.RelayOperatorView|relaypolicy.RelayOperatorUsersView|relaypolicy.RelayOperatorUsersManage)
	invoke("profile-unmeasured")
	activityAt := issuedAt.Add(-time.Second).UnixMilli()
	input["activityAtMs"] = activityAt
	if _, err := gate.change(ctx, strings.Repeat("6", 64), func(ctx context.Context, tx *sql.Tx) error {
		if err := relaypolicy.EnsureGrantActivitySchema(ctx, tx); err != nil {
			return err
		}
		if _, err := relaypolicy.StoreGrantActivity(ctx, tx, fixture.scope, issuedAt, grant.ProfileID, grant.ID,
			relaypolicy.GrantActivity{ConnectedMS: activityAt}); err != nil {
			return err
		}
		_, err := observeRelayRoster(ctx, tx, fixture.scope, grant.ProfileID, issuedAt, 15*time.Minute, 4, rosterProof,
			func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
				return nil
			})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	gate.grantActivity = &relayGrantActivityBuffer{}
	before := fixture.transitions
	invoke("manage")
	if fixture.transitions != before+10 {
		t.Fatalf("wanted one Host prepare/finalize per approved action, transitions %d→%d", before, fixture.transitions)
	}
	var actual int64
	if err := runtime.store.db.QueryRowContext(ctx, `SELECT expires_at_ms FROM relay_admission_grants WHERE grant_id=?`, grant.ID).Scan(&actual); err != nil ||
		actual != input["afterMs"] {
		t.Fatalf("signed requested expiry did not persist: %d %v", actual, err)
	}
	var count, banRevision int
	var banned bool
	if err := runtime.store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_admission_grants WHERE profile_id=? AND revoked_at_ms IS NOT NULL`, grant.ProfileID).Scan(&count); err != nil || count != 2 {
		t.Fatalf("the exact granted branches were not durably retired: %d %v", count, err)
	}
	if err := runtime.store.db.QueryRowContext(ctx, `SELECT revision,banned FROM relay_admission_profile_bans WHERE profile_id=?`, grant.ProfileID).Scan(&banRevision, &banned); err != nil || banRevision != 2 || banned {
		t.Fatalf("expected successful ban and lift, revision %d banned %v err %v", banRevision, banned, err)
	}
	assign("5", 2, relaypolicy.RelayOperatorView|relaypolicy.RelayOperatorAuditView)
	// Roll one virtual minute to expose both an actual populated window and
	// the partial current window without sleeping or making fake event counts.
	fixture.clock = fixture.clock.Truncate(time.Minute).Add(time.Minute)
	invoke("observe-audit")
	assign("7", 3, relaypolicy.RelayOperatorView|relaypolicy.RelayOperatorPolicyManage)
	// Retain the same authenticated runtime and SQLite while giving this phase
	// its own endpoint rate budget after the other synthetic loopback actors.
	input["base"], input["certificate"], input["fingerprint"] = newEndpoint()
	input["maxGrantLifetimeMs"] = (30 * time.Minute).Milliseconds()
	before = fixture.transitions
	invoke("grant-policy")
	if fixture.transitions != before+2 {
		t.Fatalf("wanted one Host prepare/finalize for the Client lifetime policy, transitions %d→%d", before, fixture.transitions)
	}
	if err := runtime.store.db.QueryRowContext(ctx, `SELECT max_lifetime_ms FROM relay_grant_lifetime_policy WHERE relay_id=? AND generation_id=?`,
		fixture.scope.RelayID, fixture.scope.GenerationID).Scan(&actual); err != nil || actual != input["maxGrantLifetimeMs"] {
		t.Fatalf("signed requested lifetime policy did not persist: %d %v", actual, err)
	}
}
