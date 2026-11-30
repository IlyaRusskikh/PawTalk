//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayOwnRosterReadRequiresActiveGrantAndContinuousDevice(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	consent, _, host, fixture := newDirectConsentPublisherFixture(t)
	gate := consent.gate
	signer, reader := newTestMemberSigner(74), newTestMemberSigner(75).device
	initial := signTestRelayRoster(t, signer.root, signer.device, verifiedRelayRoster{}, fixture.now, reader)
	genesis := verifiedTestRelayRoster(t, initial)
	const grantID = "qualified-own-roster-read"
	const alternateGrantID = "qualified-other-own-roster-read"
	if _, err := gate.change(ctx, strings.Repeat("b", 64), func(ctx context.Context, tx *sql.Tx) error {
		for _, id := range []string{grantID, alternateGrantID} {
			if err := relaypolicy.IssueGrant(ctx, tx, fixture.now, testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4}),
				relaypolicy.GrantRequest{ID: id, ProfileID: genesis.profileID, Source: relaypolicy.OperatorGrant,
					ExpiresAt: fixture.now.Add(3 * time.Hour)}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	install := func(proof relayRosterProof) verifiedRelayRoster {
		t.Helper()
		roster := verifiedTestRelayRoster(t, proof)
		if _, err := gate.change(ctx, roster.head, func(ctx context.Context, tx *sql.Tx) error {
			decision, err := observeRelayRoster(ctx, tx, fixture.scope, genesis.profileID, fixture.now, 15*time.Minute, 4, proof,
				func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
					return nil
				})
			if decision != relayRosterAccepted && err == nil {
				return errRelayRosterDenied
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return roster
	}
	install(initial)
	fixture.now = fixture.now.Add(31 * time.Minute)
	second := install(signTestRelayRoster(t, signer.root, signer.device, genesis, fixture.now, reader))
	if initial.Record.ExpiresMS >= fixture.now.UnixMilli() {
		t.Fatal("test requires an expired anchor")
	}
	readerID := publicKeyID(reader.Public().(ed25519.PublicKey))
	base := relayDeviceMailbox{gate: gate}
	disabled := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(base, 4))(ctx)
	base.ownRosterRead = true
	dial := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(base, 4))
	peer := dial(ctx)

	request := func(connection *relayAttachmentHTTPTestPeer, scope relaypolicy.FriendCodeScope, claim relayMailboxHTTPRequest,
		key ed25519.PrivateKey) map[string]any {
		t.Helper()
		binding, err := relayConnectionBinding(connection.connection)
		if err != nil {
			t.Fatal(err)
		}
		frame, err := relayOwnRosterReadFrame(scope, claim, binding)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"op": "getOwnRoster", "profileId": claim.profileID, "deviceId": claim.deviceID,
			"grantId": claim.grantID, "knownRevision": claim.knownRevision, "knownHead": claim.knownHead,
			"signature": b64.EncodeToString(ed25519.Sign(key, frame))}
	}
	deny := func(connection *relayAttachmentHTTPTestPeer, value map[string]any) {
		t.Helper()
		var denial map[string]string
		readRelayAttachmentHTTPTestResponse(t, connection.post(t, ctx, value), http.StatusForbidden, &denial)
		if len(denial) != 1 || denial["error"] != "denied" {
			t.Fatalf("own roster denial leaked data: %v", denial)
		}
	}
	claim := relayMailboxHTTPRequest{profileID: genesis.profileID, deviceID: readerID, grantID: grantID,
		knownRevision: 1, knownHead: genesis.head}
	transitions := host.transitions
	deny(disabled, request(disabled, fixture.scope, claim, reader))
	forged := claim
	forged.grantID = "route-sender"
	deny(peer, request(peer, fixture.scope, forged, reader))
	forged = claim
	forged.knownRevision = 2
	deny(peer, request(peer, fixture.scope, forged, reader))
	forged = claim
	forged.profileID = strings.Repeat("a", 64)
	deny(peer, request(peer, fixture.scope, forged, reader))
	deny(peer, request(peer, fixture.scope, claim, signer.device))
	wrongScope := fixture.scope
	wrongScope.GenerationID = strings.Repeat("9", 64)
	deny(peer, request(peer, wrongScope, claim, reader))
	signed := request(peer, fixture.scope, claim, reader)
	signed["grantId"] = alternateGrantID
	deny(peer, signed)
	signed["grantId"] = grantID
	deny(dial(ctx), signed)
	peer.credential = "unexpected"
	deny(peer, signed)
	peer.credential = ""
	var response relayDirectConsentRefreshRosterReply
	readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, signed), http.StatusOK, &response)
	if verifiedTestRelayRoster(t, response.Roster).head != second.head || len(response.Chain) != 1 ||
		verifiedTestRelayRoster(t, response.Chain[0]).head != genesis.head {
		t.Fatal("retained reader did not receive one exact chain from its old head")
	}
	current := claim
	current.knownRevision, current.knownHead = 2, second.head
	readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, request(peer, fixture.scope, current, reader)), http.StatusOK, &response)
	if response.Chain == nil || len(response.Chain) != 0 || verifiedTestRelayRoster(t, response.Roster).head != second.head {
		t.Fatal("exact current anchor did not return an empty chain")
	}
	if host.transitions != transitions {
		t.Fatal("read path made a Host authority mutation")
	}
	readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, map[string]any{"op": "begin", "profileId": claim.profileID,
		"deviceId": claim.deviceID, "rosterHead": claim.knownHead, "scopes": 64}), http.StatusForbidden, nil)

	third := install(signTestRelayRoster(t, signer.root, signer.device, second, fixture.now))
	deny(peer, signed)
	fourth := install(signTestRelayRoster(t, signer.root, signer.device, third, fixture.now, reader))
	deny(peer, signed)
	current.knownRevision, current.knownHead = 4, fourth.head
	readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, request(peer, fixture.scope, current, reader)), http.StatusOK, &response)
	if verifiedTestRelayRoster(t, response.Roster).head != fourth.head || len(response.Chain) != 0 {
		t.Fatal("known new head did not admit explicitly relinked device")
	}
	fixture.now = fixture.now.Add(3 * time.Hour)
	deny(peer, request(peer, fixture.scope, current, reader))
}

func TestRelayOwnRosterReadFromProtectedNodeDevice(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is required for the protected roster read fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	consent, _, host, fixture := newDirectConsentPublisherFixture(t)
	gate := consent.gate
	var enabled atomic.Bool
	oldHandler := newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: gate}, 4)
	newHandler := newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: gate, ownRosterRead: true}, 4)
	server, certificate := newRelayAttachmentHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if enabled.Load() {
			newHandler.ServeHTTP(w, r)
		} else {
			oldHandler.ServeHTTP(w, r)
		}
	}))
	certDER := certificate.Certificate[0]
	pin := sha256.Sum256(certDER)
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	const grantID = "protected-node-own-roster"
	grantExpiry := fixture.now.Add(30 * time.Minute)
	input := map[string]any{"directory": t.TempDir(), "fixtureKey": secret, "nowMs": fixture.now.UnixMilli(),
		"origin": server.URL, "certPem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})),
		"grantId": grantID, "grantExpiresAtMs": grantExpiry.UnixMilli(), "fingerprint": hex.EncodeToString(pin[:]),
		"relayId": fixture.scope.RelayID, "generationId": fixture.scope.GenerationID}
	run := func(mode string) []byte {
		t.Helper()
		input["mode"] = mode
		body, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(body)
		command := exec.CommandContext(ctx, node, filepath.Join("..", "client", "windows", "tests", "dm-relay-own-roster-client.cjs"))
		hideWindow(command)
		command.Stdin = bytes.NewReader(body)
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("Node own roster read %s: %v\n%s", mode, err, output)
		}
		return output
	}
	var local struct {
		ProfileID string             `json:"profileId"`
		DeviceID  string             `json:"deviceId"`
		Proofs    []relayRosterProof `json:"proofs"`
	}
	if err := json.Unmarshal(run("prepare"), &local); err != nil || !validHexID(local.ProfileID, 64) ||
		!validHexID(local.DeviceID, 64) || len(local.Proofs) != 5 {
		t.Fatalf("Node did not generate the linked-device continuity fixture: %v", err)
	}
	input["profileId"], input["deviceId"] = local.ProfileID, local.DeviceID
	if _, err := gate.change(ctx, strings.Repeat("b", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.IssueGrant(ctx, tx, fixture.now, testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4}),
			relaypolicy.GrantRequest{ID: grantID, ProfileID: local.ProfileID, Source: relaypolicy.OperatorGrant, ExpiresAt: grantExpiry})
	}); err != nil {
		t.Fatal(err)
	}
	install := func(proofs []relayRosterProof) {
		t.Helper()
		terminal := verifiedTestRelayRoster(t, proofs[len(proofs)-1])
		if _, err := gate.change(ctx, terminal.head, func(ctx context.Context, tx *sql.Tx) error {
			for _, proof := range proofs {
				decision, err := observeRelayRoster(ctx, tx, fixture.scope, local.ProfileID, fixture.now, 15*time.Minute, 4, proof,
					func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
						return nil
					})
				if err != nil {
					return err
				}
				if decision != relayRosterAccepted {
					return errRelayRosterDenied
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	install(local.Proofs[:4])
	input["beforeHead"] = verifiedTestRelayRoster(t, local.Proofs[1]).head
	input["afterHead"] = verifiedTestRelayRoster(t, local.Proofs[3]).head
	assertRead := func(mode string) {
		t.Helper()
		if got := run(mode); !bytes.Equal(got, []byte("PASS protected own roster "+mode)) {
			t.Fatalf("unexpected Node read result: %s", got)
		}
	}
	transitions := host.transitions
	assertRead("older-relay")
	enabled.Store(true)
	assertRead("enrollment-head-advanced")
	assertRead("lock-after-response")
	assertRead("updated")
	input["beforeHead"] = input["afterHead"]
	assertRead("unchanged")
	assertRead("enrollment-wrong-grant")
	assertRead("enrollment-community-changed")
	assertRead("enrollment-confirmed")
	if host.transitions != transitions {
		t.Fatal("read-only refresh mutated Host authority")
	}
	install(local.Proofs[4:])
	assertRead("removed")
}
