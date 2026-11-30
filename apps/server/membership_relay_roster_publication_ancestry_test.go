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

func TestRelayRosterPublicationBridgesAuthenticatedAncestryAtomically(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	consent, _, host, fixture := newDirectConsentPublisherFixture(t)
	gate := consent.gate
	firstWriter, nextWriter := newTestMemberSigner(81), newTestMemberSigner(82).device
	first := verifiedTestRelayRoster(t, signTestRelayRoster(t, firstWriter.root, firstWriter.device, verifiedRelayRoster{}, fixture.now))
	// Rotate writer in an expired intermediate. The terminal proof carries
	// the root-signed approval for transfer from the Relay's current head.
	second := verifiedTestRelayRoster(t, signTestRelayRoster(t, firstWriter.root, nextWriter, first, fixture.now.Add(-15*time.Minute)))
	follow := func(prior verifiedRelayRoster, expires time.Time) verifiedRelayRoster {
		t.Helper()
		proof := prior.proof
		proof.Record.Predecessor = prior.head
		proof.Record.Revision++
		proof.Record.ExpiresMS = expires.UnixMilli()
		return verifiedTestRelayRoster(t, signTestRelayRosterRecord(t, proof, nextWriter))
	}
	third := follow(second, fixture.now.Add(-time.Minute))
	fourth := follow(third, fixture.now.Add(9*time.Minute))
	lateFourth := follow(third, fixture.now.Add(16*time.Minute))
	fifth := follow(fourth, fixture.now.Add(11*time.Minute))
	const grantID = "ancestry-publishing-grant"
	_, err := gate.change(ctx, strings.Repeat("b", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.IssueGrant(ctx, tx, fixture.now, testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4}),
			relaypolicy.GrantRequest{ID: grantID, ProfileID: first.profileID, Source: relaypolicy.OperatorGrant,
				ExpiresAt: fixture.now.Add(30 * time.Minute)})
	})
	if err != nil {
		t.Fatal(err)
	}
	mailbox := relayDeviceMailbox{gate: gate, rosterPublisher: &relayRosterPublisher{gate: gate,
		policy: relayRosterPublicationPolicy{maxWindow: 15 * time.Minute, maxStoredProfiles: 4}}}
	dial := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	peer := dial(ctx)
	requestFor := func(connection *relayAttachmentHTTPTestPeer, terminal verifiedRelayRoster, grantID string, writer ed25519.PrivateKey) map[string]any {
		t.Helper()
		binding, err := relayConnectionBinding(connection.connection)
		if err != nil {
			t.Fatal(err)
		}
		frame, err := relayRosterPublicationFrame(fixture.scope, grantID, terminal.head, binding)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"op": "publishRoster", "grantId": grantID, "roster": terminal.proof,
			"signature": b64.EncodeToString(ed25519.Sign(writer, frame))}
	}
	request := func(terminal verifiedRelayRoster, grantID string, writer ed25519.PrivateKey) map[string]any {
		return requestFor(peer, terminal, grantID, writer)
	}
	denyFor := func(connection *relayAttachmentHTTPTestPeer, value map[string]any) {
		t.Helper()
		var reply map[string]string
		readRelayAttachmentHTTPTestResponse(t, connection.post(t, ctx, value), http.StatusForbidden, &reply)
		if len(reply) != 1 || reply["error"] != "denied" {
			t.Fatalf("publication exposed denial details: %v", reply)
		}
	}
	deny := func(value map[string]any) { denyFor(peer, value) }
	expect := func(value map[string]any, decision relayRosterDecision, head string, revision int64) {
		t.Helper()
		var reply map[string]json.RawMessage
		readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, value), http.StatusOK, &reply)
		count := 2
		if revision != 0 {
			count++
		}
		wantDecision, _ := json.Marshal(decision)
		wantHead, _ := json.Marshal(head)
		wantRevision, _ := json.Marshal(revision)
		if len(reply) != count || string(reply["decision"]) != string(wantDecision) ||
			string(reply["rosterHead"]) != string(wantHead) || (revision != 0 && string(reply["revision"]) != string(wantRevision)) {
			t.Fatalf("publication response = %v; want decision %q, head %q, revision %d", reply, decision, head, revision)
		}
	}
	expectStored := func(want verifiedRelayRoster, historyCount int) {
		t.Helper()
		tx := fixture.tx(t)
		defer tx.Rollback()
		stored, err := loadRelayRoster(ctx, tx, fixture.scope, first.profileID)
		if err != nil || stored.head != want.head || stored.quarantined {
			t.Fatalf("stored head = %q, quarantined = %t, error = %v; want %q", stored.head, stored.quarantined, err, want.head)
		}
		var count int
		err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_session_roster_history
			WHERE relay_id=? AND generation_id=? AND profile_id=?`, fixture.scope.RelayID, fixture.scope.GenerationID, first.profileID).Scan(&count)
		if err != nil || count != historyCount {
			t.Fatalf("retained proof count = %d, error = %v; want %d", count, err, historyCount)
		}
		if count > 0 {
			if _, err := loadFriendRosterChain(ctx, tx, fixture.scope, stored, 1, first.head); err != nil {
				t.Fatal(err)
			}
		}
	}

	gap := request(fourth, grantID, nextWriter)
	batch := request(fourth, grantID, nextWriter)
	batch["ancestors"] = []relayRosterProof{second.proof, third.proof}
	deny(gap)
	deny(batch) // Ancestry cannot bootstrap a new generation.
	expect(request(first, grantID, firstWriter.device), relayRosterAccepted, first.head, 0)
	transitions := host.transitions

	expect(gap, relayRosterAncestryRequired, first.head, 1)
	deny(request(fourth, "other-grant", nextWriter))
	deny(request(fourth, grantID, firstWriter.device))
	readRelayAttachmentHTTPTestResponse(t, dial(ctx).post(t, ctx, gap), http.StatusForbidden, nil)
	deny(request(lateFourth, grantID, nextWriter))
	invalid := request(fourth, grantID, nextWriter)
	invalid["ancestors"] = []relayRosterProof{third.proof}
	deny(invalid)
	for _, bad := range []any{nil, []relayRosterProof{}, make([]relayRosterProof, relayRosterPublicationAncestorLimit+1)} {
		connection := dial(ctx) // A parsing denial closes this connection.
		badShape := requestFor(connection, fourth, grantID, nextWriter)
		badShape["ancestors"] = bad
		denyFor(connection, badShape)
	}
	encoded, err := json.Marshal(second.proof)
	if err != nil {
		t.Fatal(err)
	}
	invalid["ancestors"] = []any{json.RawMessage(strings.Replace(string(encoded), `"version":2`, `"version":2,"version":2`, 1)), third.proof}
	deny(invalid)
	invalid = request(lateFourth, grantID, nextWriter)
	invalid["ancestors"] = []relayRosterProof{second.proof, third.proof}
	deny(invalid) // Both expired intermediates fit; the live terminal is too far in the future.
	expectStored(first, 0)
	if host.transitions != transitions {
		t.Fatal("read-only gap or rejected suffix changed Host authority")
	}

	expect(batch, relayRosterAccepted, fourth.head, 0)
	expect(batch, relayRosterUnchanged, fourth.head, 0)
	expectStored(fourth, 3)
	if host.transitions != transitions+2 {
		t.Fatal("an ancestry batch did not use exactly one Host transition")
	}

	fork := follow(second, fixture.now.Add(-2*time.Minute))
	forkFourth := follow(fork, fixture.now.Add(9*time.Minute))
	forkBatch := request(forkFourth, grantID, nextWriter)
	forkBatch["ancestors"] = []relayRosterProof{second.proof, fork.proof}
	deny(forkBatch)
	expectStored(fourth, 3)
	overlap := request(fifth, grantID, nextWriter)
	overlap["ancestors"] = []relayRosterProof{third.proof, fourth.proof}
	expect(overlap, relayRosterAccepted, fifth.head, 0)
	expectStored(fifth, 4)
	if host.transitions != transitions+4 {
		t.Fatal("rejected batch fork or exact overlap changed Host authority unexpectedly")
	}
}
