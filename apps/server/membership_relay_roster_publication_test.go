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
	"io"
	"net/http"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayRosterPublicationAuthorizesBeforeSessionOnExactTLSConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	consent, _, host, fixture := newDirectConsentPublisherFixture(t)
	gate := consent.gate
	signer := newTestMemberSigner(74)
	proof := signTestRelayRoster(t, signer.root, signer.device, verifiedRelayRoster{}, fixture.now)
	candidate := verifiedTestRelayRoster(t, proof)
	const grantID = "qualified-publishing-grant"
	_, err := gate.change(ctx, strings.Repeat("b", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.IssueGrant(ctx, tx, fixture.now, testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4}),
			relaypolicy.GrantRequest{ID: grantID, ProfileID: candidate.profileID, Source: relaypolicy.OperatorGrant,
				ExpiresAt: fixture.now.Add(30 * time.Minute)})
	})
	if err != nil {
		t.Fatal(err)
	}
	gate.runtime = fixture.runtime(t, relayRosterSessionAuthority(func(_ context.Context, _ membershipIdentityQuery,
		scope relaypolicy.FriendCodeScope, claim relaySessionClaim, required relayRequestScope, now time.Time) (relayRosterSessionWindow, error) {
		if claim.ProfileID != candidate.profileID || required != relayDirectReceive {
			return relayRosterSessionWindow{}, errRelaySessionDenied
		}
		return relayRosterSessionWindow{Scope: scope, Head: claim.RosterHead, GrantID: grantID,
			Allowed: required, ExpiresMS: now.Add(time.Minute).UnixMilli()}, nil
	}))
	base := relayDeviceMailbox{gate: gate}
	disabled := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(base, 4))(ctx)
	base.rosterPublisher = &relayRosterPublisher{gate: gate, policy: relayRosterPublicationPolicy{
		maxWindow: 15 * time.Minute, maxStoredProfiles: 4,
	}}
	dial := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(base, 4))
	peer := dial(ctx)
	request := func(connection *relayAttachmentHTTPTestPeer, scope relaypolicy.FriendCodeScope, grant string,
		roster relayRosterProof, key ed25519.PrivateKey) map[string]any {
		t.Helper()
		binding, err := relayConnectionBinding(connection.connection)
		if err != nil {
			t.Fatal(err)
		}
		frame, err := relayRosterPublicationFrame(scope, grant, verifiedTestRelayRoster(t, roster).head, binding)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"op": "publishRoster", "grantId": grant, "roster": roster,
			"signature": b64.EncodeToString(ed25519.Sign(key, frame))}
	}
	post := func(connection *relayAttachmentHTTPTestPeer, value map[string]any, status int, want relayRosterPublicationResult) {
		t.Helper()
		if status != http.StatusOK {
			var denial map[string]string
			readRelayAttachmentHTTPTestResponse(t, connection.post(t, ctx, value), status, &denial)
			if len(denial) != 1 || denial["error"] != "denied" {
				t.Fatalf("publication exposed denial details: %v", denial)
			}
			return
		}
		var result map[string]string
		readRelayAttachmentHTTPTestResponse(t, connection.post(t, ctx, value), status, &result)
		count := 1
		if want.RosterHead != "" {
			count++
		}
		if len(result) != count || result["decision"] != string(want.Decision) || result["rosterHead"] != want.RosterHead {
			t.Fatalf("publication = %v; want %+v", result, want)
		}
	}
	noReply := relayRosterPublicationResult{}
	post(disabled, request(disabled, fixture.scope, grantID, proof, signer.device), http.StatusForbidden, noReply)
	claim := map[string]any{"op": "begin", "profileId": candidate.profileID, "deviceId": proof.Approval.WriterDevice,
		"rosterHead": candidate.head, "scopes": relayDirectReceive}
	readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, claim), http.StatusForbidden, nil)
	post(peer, request(peer, fixture.scope, "route-sender", proof, signer.device), http.StatusForbidden, noReply)
	post(peer, request(peer, fixture.scope, grantID, proof, newTestMemberSigner(75).device), http.StatusForbidden, noReply)
	wrongScope := fixture.scope
	wrongScope.GenerationID = strings.Repeat("9", 64)
	post(peer, request(peer, wrongScope, grantID, proof, signer.device), http.StatusForbidden, noReply)
	publication := request(peer, fixture.scope, grantID, proof, signer.device)
	post(dial(ctx), publication, http.StatusForbidden, noReply)
	peer.credential = "unexpected"
	post(peer, publication, http.StatusForbidden, noReply)
	peer.credential = ""
	encoded, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	malformed := request(peer, fixture.scope, grantID, proof, signer.device)
	malformed["roster"] = json.RawMessage(strings.Replace(string(encoded), `"version":2`, `"version":2,"version":2`, 1))
	post(peer, malformed, http.StatusForbidden, noReply)
	transitions := host.transitions
	post(peer, publication, http.StatusOK, relayRosterPublicationResult{Decision: relayRosterAccepted, RosterHead: candidate.head})
	post(peer, publication, http.StatusOK, relayRosterPublicationResult{Decision: relayRosterUnchanged, RosterHead: candidate.head})
	if host.transitions != transitions+2 {
		t.Fatal("idempotent retransmission advanced Manager authority")
	}
	baseFixture := &managedAttachmentTestFixture{relaySessionTestFixture: fixture.relaySessionTestFixture}
	headers := signInRelayAttachmentHTTPTestPeer(t, ctx, dial(ctx), baseFixture, candidate.profileID,
		proof.Approval.WriterDevice, relayDirectReceive, signer.device, "")
	if headers.Get("PawTalk-Direct-Consent") != "" || headers.Get("PawTalk-Direct-Consent-Issue") != "" {
		t.Fatal("roster publication enabled an unrelated consent capability")
	}
	fork := proof
	fork.Record.ExpiresMS = fixture.now.Add(-time.Millisecond).UnixMilli()
	fork = signTestRelayRosterRecord(t, fork, signer.device)
	post(peer, request(peer, fixture.scope, grantID, fork, signer.device), http.StatusOK,
		relayRosterPublicationResult{Decision: relayRosterQuarantined})
	post(peer, publication, http.StatusOK, relayRosterPublicationResult{Decision: relayRosterQuarantined})
	if host.transitions != transitions+4 {
		t.Fatal("published fork was not durably quarantined exactly once")
	}
	readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, claim), http.StatusForbidden, nil)
	fixture.now = fixture.now.Add(30 * time.Minute)
	post(peer, publication, http.StatusForbidden, noReply)
}

func TestRelayRosterPublicationFromProtectedNodeIdentity(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is required for the cross-runtime protected roster publication fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	consent, _, host, fixture := newDirectConsentPublisherFixture(t)
	gate := consent.gate
	publisher := &relayRosterPublisher{gate: gate, policy: relayRosterPublicationPolicy{
		maxWindow: 5 * time.Minute, maxStoredProfiles: 4,
	}}
	handler := newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: gate, rosterPublisher: publisher}, 4)
	type attempt struct {
		candidate int64
		ancestors []int64
	}
	var observedMu sync.Mutex
	var observed []attempt
	server, certificate := newRelayAttachmentHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error("could not observe fixture publication request", err)
			return
		}
		var request struct {
			Roster    relayRosterProof   `json:"roster"`
			Ancestors []relayRosterProof `json:"ancestors"`
		}
		if err = json.Unmarshal(body, &request); err != nil {
			t.Error("could not decode the observed fixture publication request", err)
			return
		}
		observedMu.Lock()
		current := attempt{candidate: request.Roster.Record.Revision}
		for _, ancestor := range request.Ancestors {
			current.ancestors = append(current.ancestors, ancestor.Record.Revision)
		}
		observed = append(observed, current)
		observedMu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(body))
		handler.ServeHTTP(w, r)
	}))
	certDER := certificate.Certificate[0]
	pin := sha256.Sum256(certDER)
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	const grantID = "protected-node-roster-grant"
	grantExpiry := fixture.now.Add(30 * time.Minute)
	input := map[string]any{"directory": t.TempDir(), "fixtureKey": secret, "nowMs": fixture.now.UnixMilli(),
		"origin": server.URL, "certPem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})),
		"grantId": grantID, "grantExpiresAtMs": grantExpiry.UnixMilli()}
	run := func(mode string) []byte {
		t.Helper()
		input["mode"] = mode
		body, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(body)
		command := exec.CommandContext(ctx, node, filepath.Join("..", "client", "windows", "tests", "dm-relay-roster-publication-client.cjs"))
		hideWindow(command)
		command.Stdin = bytes.NewReader(body)
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("Node roster publication %s: %v\n%s", mode, err, output)
		}
		return output
	}
	var enrolled struct {
		ProfileID  string `json:"profileId"`
		DeviceID   string `json:"deviceId"`
		RosterHead string `json:"rosterHead"`
	}
	if err := json.Unmarshal(run("enroll"), &enrolled); err != nil || !validHexID(enrolled.ProfileID, 64) ||
		!validHexID(enrolled.DeviceID, 64) || !validHexID(enrolled.RosterHead, 64) {
		t.Fatalf("Node enrollment did not return the three public identifiers: %v", err)
	}
	input["expected"] = map[string]string{"relayId": fixture.scope.RelayID, "generationId": fixture.scope.GenerationID,
		"fingerprint": hex.EncodeToString(pin[:]), "profileId": enrolled.ProfileID, "deviceId": enrolled.DeviceID,
		"rosterHead": enrolled.RosterHead}
	assertPublication := func(mode string) {
		t.Helper()
		if output := run(mode); !bytes.Equal(output, []byte("PASS "+mode+" Relay roster through protected Node publication")) {
			t.Fatalf("unexpected Node publication result: %s", output)
		}
	}
	assertPublication("denied")
	if host.transitions != 0 {
		t.Fatal("publication without a grant changed Manager authority")
	}
	if _, err := gate.change(ctx, strings.Repeat("b", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.IssueGrant(ctx, tx, fixture.now, testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4}),
			relaypolicy.GrantRequest{ID: grantID, ProfileID: enrolled.ProfileID, Source: relaypolicy.OperatorGrant,
				ExpiresAt: grantExpiry})
	}); err != nil {
		t.Fatal(err)
	}
	assertPublication("fence-denied")
	if host.transitions != 2 {
		t.Fatal("publication reached Manager after the local grant fence denied handoff")
	}
	assertPublication("accepted")
	assertPublication("unchanged")
	if host.transitions != 4 {
		t.Fatalf("expected one grant commit and one roster commit; got %d Manager transitions", host.transitions)
	}
	stored, err := loadRelayRoster(ctx, fixture.store.db, fixture.scope, enrolled.ProfileID)
	if err != nil || stored.head != enrolled.RosterHead || stored.quarantined || stored.proof.Approval.WriterDevice != enrolled.DeviceID {
		t.Fatalf("published Node roster did not match stored signed authority: %v", err)
	}
	advance := func() string {
		t.Helper()
		var advanced struct {
			ProfileID  string `json:"profileId"`
			DeviceID   string `json:"deviceId"`
			RosterHead string `json:"rosterHead"`
		}
		expected := input["expected"].(map[string]string)
		if err := json.Unmarshal(run("advance"), &advanced); err != nil || advanced.ProfileID != enrolled.ProfileID ||
			advanced.DeviceID != enrolled.DeviceID || !validHexID(advanced.RosterHead, 64) || advanced.RosterHead == expected["rosterHead"] {
			t.Fatalf("Node did not produce a protected successor of the published roster: %v", err)
		}
		expected["rosterHead"] = advanced.RosterHead
		return advanced.RosterHead
	}
	secondHead := advance()
	assertPublication("accepted")
	assertPublication("unchanged")
	if host.transitions != 6 {
		t.Fatalf("expected exactly one additional successor commit; got %d Manager transitions", host.transitions)
	}
	stored, err = loadRelayRoster(ctx, fixture.store.db, fixture.scope, enrolled.ProfileID)
	if err != nil || stored.head != secondHead || stored.quarantined || stored.proof.Record.Revision != 2 ||
		stored.proof.Record.Predecessor != enrolled.RosterHead || stored.proof.Approval.WriterDevice != enrolled.DeviceID ||
		len(stored.proof.Record.Devices) != 2 {
		t.Fatalf("published Node successor did not match stored signed authority: %v", err)
	}

	thirdHead := advance()
	fourthHead := advance()
	assertPublication("accepted-after-gap")
	assertPublication("unchanged")
	if host.transitions != 8 {
		t.Fatalf("expected one atomic authority commit to import the missing ancestor and terminal proof; got %d Manager transitions", host.transitions)
	}
	stored, err = loadRelayRoster(ctx, fixture.store.db, fixture.scope, enrolled.ProfileID)
	if err != nil || stored.head != fourthHead || stored.quarantined || stored.proof.Record.Revision != 4 ||
		stored.proof.Record.Predecessor != thirdHead || stored.proof.Approval.WriterDevice != enrolled.DeviceID ||
		len(stored.proof.Record.Devices) != 4 {
		t.Fatalf("published Node gap successor did not match stored signed authority: %v", err)
	}
	observedMu.Lock()
	defer observedMu.Unlock()
	want := []attempt{{candidate: 1}, {candidate: 1}, {candidate: 1}, {candidate: 2}, {candidate: 2},
		{candidate: 4}, {candidate: 4, ancestors: []int64{3}}, {candidate: 4}}
	if !reflect.DeepEqual(observed, want) {
		t.Fatalf("Node sent ancestry before the verified gap hint, an unexpected revision, or excess history: got %+v", observed)
	}
}
