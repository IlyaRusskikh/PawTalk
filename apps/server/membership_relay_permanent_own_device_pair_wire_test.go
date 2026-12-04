//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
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

func TestPermanentOwnDevicePairDesktopGoldenSignatures(t *testing.T) {
	type operatorWire struct {
		ServerID, CutoverDigest, RelayID, GenerationID                              string
		OriginalProfileID, EffectiveProfileID, DeviceID                             string
		HeadOperation, HeadDigest, OperationID, Signature                           string
		ProfileID, FirstDeviceID, SecondDeviceID, ApprovalDigest                    string
		Category, RosterHead, GrantID, Nonce, FirstConfirmation, SecondConfirmation string
		HeadRevision, FirstRevision, SecondRevision, ValidUntilMS                   int64
		ExpiresAtMS, ConfirmUntilMS                                                 int64
	}
	var golden struct {
		ApprovalDigest string
		PublicKeys     struct {
			Devices  [2]string
			Operator string
		}
		Issue, Revoke operatorWire
	}
	raw, err := os.ReadFile(filepath.Join("..", "client", "windows", "tests", "friends-permanent-own-device-pair.golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatal(err)
	}
	scope := relaypolicy.FriendCodeScope{RelayID: golden.Issue.RelayID, GenerationID: golden.Issue.GenerationID}
	key := relayPermanentOwnDevicePairKey{profile: golden.Issue.ProfileID, devices: [2]string{golden.Issue.FirstDeviceID, golden.Issue.SecondDeviceID}}
	terms := relayPermanentOwnDeviceTerms{pair: key, category: golden.Issue.Category, rosterHead: golden.Issue.RosterHead,
		grant: golden.Issue.GrantID, nonce: golden.Issue.Nonce, revisions: [2]int64{golden.Issue.FirstRevision, golden.Issue.SecondRevision},
		expiresMS: golden.Issue.ExpiresAtMS, confirmUntilMS: golden.Issue.ConfirmUntilMS}
	digest, err := terms.digest(scope)
	if err != nil || digest != golden.ApprovalDigest || digest != golden.Revoke.ApprovalDigest {
		t.Fatalf("desktop and Go terms differ: %s %v", digest, err)
	}
	verify := func(public, signature string, frame []byte) {
		t.Helper()
		pub, pubErr := decodeFixed(public, ed25519.PublicKeySize)
		sig, sigErr := decodeFixed(signature, ed25519.SignatureSize)
		if pubErr != nil || sigErr != nil || !ed25519.Verify(pub, frame, sig) {
			t.Fatal("Go rejected the desktop golden signature")
		}
	}
	for index, signature := range [2]string{golden.Issue.FirstConfirmation, golden.Issue.SecondConfirmation} {
		frame, err := relayPermanentOwnDeviceConfirmationFrame(digest, key.devices[index])
		if err != nil {
			t.Fatal(err)
		}
		rawKey, err := decodeFixed(golden.PublicKeys.Devices[index], ed25519.PublicKeySize)
		if err != nil || publicKeyID(rawKey) != key.devices[index] {
			t.Fatalf("golden device %d does not identify its signature key", index)
		}
		verify(golden.PublicKeys.Devices[index], signature, frame)
	}
	for index, wire := range []operatorWire{golden.Issue, golden.Revoke} {
		isRevoke := index == 1
		request := relayPermanentOwnDevicePairRequest{serverID: wire.ServerID, operation: wire.OperationID,
			actor: relaypolicy.RelayOperatorBinding{Room: relaypolicy.FriendCodeScope{RelayID: wire.RelayID, GenerationID: wire.GenerationID},
				CutoverDigest: wire.CutoverDigest, OriginalProfileID: wire.OriginalProfileID,
				EffectiveProfileID: wire.EffectiveProfileID, DeviceID: wire.DeviceID},
			head:    relayHostAuthorityHead{Revision: wire.HeadRevision, Operation: wire.HeadOperation, Digest: wire.HeadDigest},
			untilMS: wire.ValidUntilMS, revoke: isRevoke, approvalDigest: digest,
			terms: relayPermanentOwnDeviceTerms{pair: relayPermanentOwnDevicePairKey{profile: wire.ProfileID,
				devices: [2]string{wire.FirstDeviceID, wire.SecondDeviceID}}, revisions: [2]int64{wire.FirstRevision, wire.SecondRevision}},
		}
		frame, err := request.frame()
		if err != nil {
			t.Fatal(err)
		}
		verify(golden.PublicKeys.Operator, wire.Signature, frame)
	}
}

func TestPermanentOwnDevicePairDesktopProtectedHTTPS(t *testing.T) {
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
	gate, runtime, now := fixture.gate, fixture.runtime, fixture.clock
	gate.runtime.ownDeviceSync = true
	policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
	gate.operatorAccess = &policy
	friends, sibling := newTestMemberSigner(71), newTestMemberSigner(72).device
	proof := signTestRelayRoster(t, friends.root, friends.device, verifiedRelayRoster{}, now, sibling)
	roster := verifiedTestRelayRoster(t, proof)
	deviceIDs := [2]string{proof.Record.Devices[0].DeviceID, proof.Record.Devices[1].DeviceID}
	devices := [2]ed25519.PrivateKey{friends.device, sibling}
	if publicKeyID(friends.device.Public().(ed25519.PublicKey)) != deviceIDs[0] {
		devices[0], devices[1] = devices[1], devices[0]
	}
	const grantID = "ear08-pair-wire-fixture"
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if _, err := gate.change(ctx, strings.Repeat("3", 64), func(ctx context.Context, tx *sql.Tx) error {
		if err := relaypolicy.EnsureRelayOperatorSchema(ctx, tx); err != nil {
			return err
		}
		operator, err := runtime.store.relayOperatorBinding(ctx, tx, fixture.scope, fixture.member.DeviceID)
		if err != nil {
			return err
		}
		if _, _, err := relaypolicy.SetRelayOperatorScopes(ctx, tx, operator, 0, relayOperatorMutationScopes); err != nil {
			return err
		}
		if err := relaypolicy.IssueGrant(ctx, tx, now, policy, relaypolicy.GrantRequest{ID: grantID,
			ProfileID: roster.profileID, Source: relaypolicy.OperatorGrant, ExpiresAt: now.Add(5 * time.Minute)}); err != nil {
			return err
		}
		_, err = observeRelayRoster(ctx, tx, fixture.scope, roster.profileID, now, 15*time.Minute, 4, proof,
			func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
				return nil
			})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	mailbox := newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: gate, admissionCapacity: &policy.Capacity}, 2).(*relayMailboxHTTPHandler)
	server, certificate := newRelayAttachmentHTTPTestServer(t, protectedStandaloneHTTPHandler(runtime, config{}, nil, mailbox))
	fingerprint := sha256.Sum256(certificate.Certificate[0])
	input, err := json.Marshal(map[string]any{
		"base": server.URL, "nowMs": now.UnixMilli(), "serverId": runtime.serverID, "cutoverDigest": runtime.cutoverDigest,
		"certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})),
		"fingerprint": hex.EncodeToString(fingerprint[:]), "profileId": roster.profileID, "deviceIds": deviceIDs,
		"deviceSeeds": []string{hex.EncodeToString(devices[0].Seed()), hex.EncodeToString(devices[1].Seed())},
		"rosterHead":  roster.head, "grantId": grantID, "fixtureDirectory": t.TempDir(),
		"credentials": map[string]string{
			"root": hex.EncodeToString(fixture.communityKey.root.Seed()), "device": hex.EncodeToString(fixture.communityKey.device.Seed()),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join("..", "client", "windows", "tests", "friends-permanent-own-device-pair-https.cjs")
	command := exec.CommandContext(ctx, executable, script)
	command.Stdin = bytes.NewReader(input)
	output, err := command.CombinedOutput()
	if err != nil || !bytes.Contains(output, []byte("PASS protected permanent own-device pair over pinned Go HTTPS")) {
		t.Fatalf("desktop pair confirmations, operator issue and revoke: %v\n%s", err, output)
	}
	if fixture.transitions != 6 {
		t.Fatalf("the exact issue retry mutated Host authority or a new operation was missing: %d transitions", fixture.transitions)
	}
	t.Log(strings.TrimSpace(string(output)))
}
