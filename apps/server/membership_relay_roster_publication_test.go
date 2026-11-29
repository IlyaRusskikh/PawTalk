//go:build linux || windows

package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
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
