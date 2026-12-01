//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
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

func TestQualifiedRelayInvitationWindowsClientHTTPS(t *testing.T) {
	executable := os.Getenv("PAWTALK_TEST_RELAY_INVITATION_ELECTRON")
	if executable == "" {
		var err error
		executable, err = exec.LookPath("node")
		if err != nil {
			t.Skip("Node is required for the Windows Client invitation wire check")
		}
	}
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	fixture.advance = 0
	gate, runtime := fixture.gate, fixture.runtime
	policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4, ReservedMembers: 2})
	gate.operatorAccess = &policy
	gate.invitePolicy = &relayInvitationPolicy{maxStored: 4, maxOutstandingPerIssuer: 2, maxLifetime: time.Hour,
		maxRosterWindow: time.Hour, rates: relayRequestRateLimits{authTotal: 100, authIP: 100, contactTotal: 60, newProfile: 30, newDevice: 30}}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if _, err := gate.change(ctx, strings.Repeat("2", 64), func(ctx context.Context, tx *sql.Tx) error {
		if err := relaypolicy.EnsureRelayOperatorSchema(ctx, tx); err != nil {
			return err
		}
		binding, err := runtime.store.relayOperatorBinding(ctx, tx, fixture.scope, fixture.member.DeviceID)
		if err != nil {
			return err
		}
		_, _, err = relaypolicy.SetRelayOperatorScopes(ctx, tx, binding, 0, relayInvitationScopes)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	publisher := &relayRosterPublisher{gate: gate, policy: relayRosterPublicationPolicy{maxWindow: time.Hour, maxStoredProfiles: 4}}
	mailbox := newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: gate, rosterPublisher: publisher}, 2).(*relayMailboxHTTPHandler)
	server, certificate := newRelayAttachmentHTTPTestServer(t, protectedStandaloneHTTPHandler(runtime, config{}, nil, mailbox))
	fingerprint := sha256.Sum256(certificate.Certificate[0])
	var fixtureKey [32]byte
	if _, err := rand.Read(fixtureKey[:]); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{
		"origin": server.URL, "certPem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})),
		"fingerprint": hex.EncodeToString(fingerprint[:]), "serverId": runtime.serverID, "cutoverDigest": runtime.cutoverDigest,
		"relayId": fixture.scope.RelayID, "generationId": fixture.scope.GenerationID, "fixtureDirectory": t.TempDir(),
		"nowMs": fixture.clock.UnixMilli(), "fixtureKey": base64.StdEncoding.EncodeToString(fixtureKey[:]),
		"credentials": map[string]string{"root": hex.EncodeToString(fixture.communityKey.root.Seed()),
			"device": hex.EncodeToString(fixture.communityKey.device.Seed())},
	})
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join("..", "client", "windows", "tests", "friends-relay-invitation-https.cjs")
	command := exec.CommandContext(ctx, executable, script)
	command.Stdin = bytes.NewReader(payload)
	result, err := command.CombinedOutput()
	if err != nil || !bytes.Contains(result, []byte("PASS Relay invitation protected HTTPS")) {
		t.Fatalf("Windows Client invitation wire fixture failed: %v\n%s", err, result)
	}
	t.Log(strings.TrimSpace(string(result)))
	var redeemed, revoked, grants, rosters int
	err = runtime.store.db.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM main.relay_admission_invitations WHERE state=1),
		(SELECT COUNT(*) FROM main.relay_admission_invitations WHERE state=2),
		(SELECT COUNT(*) FROM main.relay_admission_grants WHERE source=1 AND delegation_depth=0),
		(SELECT COUNT(*) FROM main.relay_session_rosters)`).Scan(&redeemed, &revoked, &grants, &rosters)
	if err != nil || redeemed != 1 || revoked != 1 || grants != 1 || rosters != 1 {
		t.Fatalf("unexpected durable admission result: redeemed=%d revoked=%d grants=%d rosters=%d %v",
			redeemed, revoked, grants, rosters, err)
	}
}
