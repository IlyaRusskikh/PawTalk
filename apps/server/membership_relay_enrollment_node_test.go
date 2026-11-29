//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestProtectedRelayEnrollmentFromNodeToRosterPublication(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is required to test protected Community-to-Friends enrollment")
	}
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	fixture.advance = 0
	gate := fixture.gate
	enrollment := &relayEnrollmentHTTPPolicy{
		intentTTL: 5 * time.Second, grantTTL: time.Minute, maxPending: 8, maxPerSession: 2,
		admission: testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4, ReservedMembers: 2}),
	}
	publisher := &relayRosterPublisher{gate: gate, policy: relayRosterPublicationPolicy{
		maxWindow: time.Minute, maxStoredProfiles: 4,
	}}
	mailbox := newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: gate, rosterPublisher: publisher}, 4).(*relayMailboxHTTPHandler)
	mailbox.enrollment = enrollment
	server, cert := newRelayAttachmentHTTPTestServer(t, protectedStandaloneHTTPHandler(fixture.runtime, config{}, nil, mailbox))
	leaf := cert.Certificate[0]
	fingerprint := sha256.Sum256(leaf)
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	input := map[string]any{
		"directory":       t.TempDir(),
		"origin":          server.URL,
		"nowMs":           fixture.clock.UnixMilli(),
		"certPem":         string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf})),
		"fingerprint":     hex.EncodeToString(fingerprint[:]),
		"fixtureKey":      key,
		"communityRoot":   hex.EncodeToString(fixture.communityKey.root.Seed()),
		"communityDevice": hex.EncodeToString(fixture.communityKey.device.Seed()),
		"serverId":        fixture.runtime.serverID,
		"cutoverDigest":   fixture.runtime.cutoverDigest,
		"anchorDigest":    fixture.runtime.anchorDigest,
		"ownerProfileId":  fixture.member.ProfileID,
		"ownerDeviceId":   fixture.member.DeviceID,
		"relayId":         fixture.scope.RelayID,
		"generationId":    fixture.scope.GenerationID,
	}
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	run := func(t *testing.T, binary, mode string, result any) {
		t.Helper()
		input["mode"] = mode
		body, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(body)
		command := exec.CommandContext(ctx, binary, filepath.Join("..", "client", "windows", "tests", "dm-community-enrollment-client.cjs"))
		hideWindow(command)
		command.Stdin = bytes.NewReader(body)
		var diagnostic bytes.Buffer
		command.Stderr = &diagnostic
		output, err := command.Output()
		if err != nil {
			t.Fatalf("protected enrollment %s: %v\n%s\n%s", mode, err, output, diagnostic.Bytes())
		}
		if err := json.Unmarshal(output, result); err != nil {
			t.Fatalf("protected enrollment %s did not return public fixture identifiers: %v\n%s", mode, err, output)
		}
	}
	var device struct {
		ProfileID string `json:"profileId"`
		DeviceID  string `json:"deviceId"`
	}
	run(t, node, "lost", &device)
	delete(input, "communityRoot")
	delete(input, "communityDevice")
	if !validHexID(device.ProfileID, 64) || !validHexID(device.DeviceID, 64) {
		t.Fatal("protected Client did not return its enrolled public identifiers")
	}
	var grantID string
	if err := fixture.runtime.store.db.QueryRowContext(ctx, "SELECT grant_id FROM main.relay_admission_grants WHERE source=? AND profile_id=?",
		relaypolicy.MembershipGrant, device.ProfileID).Scan(&grantID); err != nil {
		t.Fatalf("grant was not durable after the lost reply: %v", err)
	}
	if _, err := loadRelayRoster(ctx, fixture.runtime.store.db, fixture.scope, device.ProfileID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("lost enrollment reply should not have published a roster: %v", err)
	}
	type publication struct {
		GrantID    string `json:"grantId"`
		RosterHead string `json:"rosterHead"`
	}
	var accepted, reopened publication
	run(t, node, "accepted", &accepted)
	run(t, node, "unchanged", &reopened)
	if accepted.GrantID != grantID || reopened != accepted || !validHexID(accepted.RosterHead, 64) {
		t.Fatal("Client did not recover the exact committed grant and roster")
	}
	t.Run("WindowsElectronTransport", func(t *testing.T) {
		electron := filepath.Join("..", "..", "node_modules", "electron", "dist", "electron.exe")
		if goruntime.GOOS != "windows" {
			t.Skip("Windows Electron transport is unavailable here")
		}
		if _, err := os.Stat(electron); err != nil {
			t.Skipf("Windows Electron is unavailable: %v", err)
		}
		var native publication
		run(t, electron, "unchanged", &native)
		if native != accepted {
			t.Fatal("Windows Electron did not reopen the exact protected enrollment")
		}
	})
	stored, err := loadRelayRoster(ctx, fixture.runtime.store.db, fixture.scope, device.ProfileID)
	if err != nil || stored.head != accepted.RosterHead || stored.proof.Approval.WriterDevice != device.DeviceID {
		t.Fatalf("published roster does not match the protected client: %v", err)
	}
	var grants int
	if err := fixture.runtime.store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM main.relay_admission_grants WHERE source=? AND profile_id=?",
		relaypolicy.MembershipGrant, device.ProfileID).Scan(&grants); err != nil || grants != 1 {
		t.Fatalf("protected enrollment retry changed grant count: %d, %v", grants, err)
	}
	if fixture.transitions != 4 {
		t.Fatalf("expected one grant commit and one roster commit, got %d Manager transitions", fixture.transitions)
	}
}
