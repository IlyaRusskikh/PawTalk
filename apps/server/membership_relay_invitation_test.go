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
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestQualifiedRelayInvitationTLSAndGeneration(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx, gate := t.Context(), fixture.gate
	stamp := fixture.clock
	// This HTTPS test can take longer than a Host observation's short
	// deadline on Windows CI. Use wall time for fresh Host observations and
	// signed request deadlines; the fixture's frozen clock would make a
	// context deadline expire before the next request is sent.
	gate.clock = time.Now
	gate.runtime.clock = time.Now
	fixture.runtime.store.now = time.Now
	policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 2, ReservedMembers: 1})
	gate.operatorAccess = &policy
	gate.runtime.authorizeSelected = relayLedgerSessionAuthority(relayRequestReceive)
	publisher := &relayRosterPublisher{gate: gate, policy: relayRosterPublicationPolicy{maxWindow: time.Hour, maxStoredProfiles: 4}}
	mailbox := newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: gate, rosterPublisher: publisher}, 2).(*relayMailboxHTTPHandler)
	disabled, _ := newRelayAttachmentHTTPTestServer(t, protectedStandaloneHTTPHandler(fixture.runtime, config{}, nil, mailbox))
	var server *httptest.Server

	operator := func(endpoint *httptest.Server, path string, body any) (int, []byte, http.Header) {
		t.Helper()
		method := http.MethodGet
		var raw []byte
		if body != nil {
			method = http.MethodPost
			var err error
			raw, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
		}
		request, err := http.NewRequestWithContext(ctx, method, endpoint.URL+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+fixture.member.Token)
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		response, err := endpoint.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		raw, err = io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, raw, response.Header
	}
	requireOperator := func(path string, body any, status int, output any) {
		t.Helper()
		got, data, _ := operator(server, path, body)
		if got != status || (output != nil && json.Unmarshal(data, output) != nil) {
			t.Fatalf("%s got %d %s, expected %d", path, got, data, status)
		}
		if path == relayInvitationListPath && (bytes.Contains(data, []byte("token")) || bytes.Contains(data, []byte("issuer"))) {
			t.Fatalf("private authority data exposed in invitation list: %s", data)
		}
	}
	assign := func(operation string, expected int64, scopes relaypolicy.RelayOperatorScopes) relayHostAuthorityHead {
		t.Helper()
		head, err := gate.change(ctx, strings.Repeat(operation, 64), func(ctx context.Context, tx *sql.Tx) error {
			if err := relaypolicy.EnsureRelayOperatorSchema(ctx, tx); err != nil {
				return err
			}
			binding, err := fixture.runtime.store.relayOperatorBinding(ctx, tx, fixture.scope, fixture.member.DeviceID)
			if err != nil {
				return err
			}
			_, _, err = relaypolicy.SetRelayOperatorScopes(ctx, tx, binding, expected, scopes)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return head
	}
	page := map[string]string{"after": ""}
	if status, _, _ := operator(disabled, relayInvitationListPath, page); status != http.StatusNotFound {
		t.Fatalf("unqualified invite endpoint returned %d", status)
	}
	disabled.Close()
	gate.invitePolicy = &relayInvitationPolicy{maxStored: 4, maxOutstandingPerIssuer: 2, maxLifetime: time.Hour,
		maxRosterWindow: time.Hour, rates: relayRequestRateLimits{authTotal: 100, authIP: 100, contactTotal: 60, newProfile: 30, newDevice: 30}}
	handler := protectedStandaloneHTTPHandler(fixture.runtime, config{}, nil, mailbox)
	server, _ = newRelayAttachmentHTTPTestServer(t, handler)
	openPinned := startRelayAttachmentHTTPTestServer(t, handler)
	requireOperator(relayInvitationListPath, page, http.StatusForbidden, nil)
	assign("1", 0, relayOperatorMutationScopes)
	requireOperator(relayInvitationListPath, page, http.StatusForbidden, nil)
	head := assign("2", 1, relayInvitationScopes)
	var access relayOperatorAccessReply
	status, data, headers := operator(server, relayOperatorAccessPath, nil)
	if status != http.StatusOK || json.Unmarshal(data, &access) != nil || headers.Get("PawTalk-Relay-Operator-Invitations") != "v1" {
		t.Fatalf("missing invitations capability: %d %s", status, data)
	}
	if bytes.Contains(data, []byte("assignmentRevision")) {
		t.Fatal("legacy operator access response changed")
	}
	var list relayInvitationList
	requireOperator(relayInvitationListPath, page, http.StatusOK, &list)
	if list.Head != head || list.AssignmentRevision != 2 || len(list.Rows) != 0 {
		t.Fatalf("unexpected empty invitation projection: %+v", list)
	}
	actorRevision := list.AssignmentRevision
	signed := func(create bool, operation, id, profile string, token [32]byte) map[string]any {
		t.Helper()
		operation, id = strings.Repeat(operation, 64), strings.Repeat(id, 64)
		deadline := time.Now().Add(30 * time.Second).UnixMilli()
		wire := map[string]any{"serverId": access.ServerID, "cutoverDigest": access.CutoverDigest, "relayId": access.RelayID,
			"generationId": access.GenerationID, "originalProfileId": access.OriginalProfileID, "effectiveProfileId": access.EffectiveProfileID,
			"deviceId": access.DeviceID, "assignmentRevision": actorRevision, "headRevision": head.Revision, "headOperation": head.Operation,
			"headDigest": head.Digest, "operationId": operation, "inviteId": id, "profileId": profile, "validUntilMs": deadline}
		fields := []string{"pawtalk-protected-relay-invitation-revoke-v1", access.ServerID, access.CutoverDigest, access.RelayID,
			access.GenerationID, access.OriginalProfileID, access.EffectiveProfileID, access.DeviceID, strconv.FormatInt(actorRevision, 10), head.Operation,
			head.Digest, strconv.FormatInt(head.Revision, 10), operation, id, profile}
		if create {
			hash := sha256.Sum256(token[:])
			digest := hex.EncodeToString(hash[:])
			expires, grantExpires := stamp.Add(5 * time.Minute).UnixMilli(), stamp.Add(time.Hour).UnixMilli()
			wire["tokenDigest"], wire["expiresAtMs"], wire["grantExpiresAtMs"] = digest, expires, grantExpires
			fields[0] = "pawtalk-protected-relay-invitation-create-v1"
			fields = append(fields, digest, strconv.FormatInt(expires, 10), strconv.FormatInt(grantExpires, 10))
		}
		frame, err := signatureFrame(append(fields, strconv.FormatInt(deadline, 10))...)
		if err != nil {
			t.Fatal(err)
		}
		wire["signature"] = b64.EncodeToString(ed25519.Sign(fixture.communityKey.device, frame))
		return wire
	}
	targetKey, otherKey := newTestMemberSigner(65), newTestMemberSigner(66)
	target := verifiedTestRelayRoster(t, signTestRelayRoster(t, targetKey.root, targetKey.device, verifiedRelayRoster{}, stamp))
	other := verifiedTestRelayRoster(t, signTestRelayRoster(t, otherKey.root, otherKey.device, verifiedRelayRoster{}, stamp))
	token, second, third := [32]byte{51}, [32]byte{52}, [32]byte{53}
	create := signed(true, "3", "a", target.profileID, token)
	requireOperator(relayInvitationMakePath, create, http.StatusOK, &head)
	requireOperator(relayInvitationMakePath, create, http.StatusConflict, nil)
	requireOperator(relayInvitationMakePath, signed(true, "4", "b", other.profileID, second), http.StatusOK, &head)
	requireOperator(relayInvitationMakePath, signed(true, "5", "c", target.profileID, third), http.StatusTooManyRequests, nil)
	requireOperator(relayInvitationListPath, page, http.StatusOK, &list)
	if list.Head != head || len(list.Rows) != 2 || list.Rows[0].State != relayInvitationPending {
		t.Fatalf("unexpected invitation projection: %+v", list)
	}
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var seats int
		err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM main.relay_admission_grants`).Scan(&seats)
		if err != nil || seats != 0 {
			t.Fatalf("creating invitations reserved %d seats: %v", seats, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	pinned := openPinned(ctx)
	pinned.endpoint = strings.TrimSuffix(pinned.endpoint, relayMailboxHTTPPath) + relayInvitationUsePath
	redeem := func(peer *relayAttachmentHTTPTestPeer, id string, value [32]byte, roster verifiedRelayRoster,
		key ed25519.PrivateKey, signBinding [32]byte, want int) relayInvitationUseResult {
		t.Helper()
		hash := sha256.Sum256(value[:])
		deadline := time.Now().Add(30 * time.Second).UnixMilli()
		id = strings.Repeat(id, 64)
		frame, err := signatureFrame("pawtalk-relay-admission-invitation-redeem-v1", fixture.scope.RelayID, fixture.scope.GenerationID,
			id, hex.EncodeToString(hash[:]), roster.profileID, roster.proof.Approval.WriterDevice,
			roster.head, strconv.FormatInt(deadline, 10), hex.EncodeToString(signBinding[:]))
		if err != nil {
			t.Fatal(err)
		}
		response := peer.post(t, ctx, map[string]any{"relayId": fixture.scope.RelayID, "generationId": fixture.scope.GenerationID,
			"inviteId": id, "token": b64.EncodeToString(value[:]), "deviceId": roster.proof.Approval.WriterDevice,
			"roster": roster.proof, "validUntilMs": deadline, "signature": b64.EncodeToString(ed25519.Sign(key, frame))})
		defer response.Body.Close()
		raw, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != want {
			t.Fatalf("redeem %q got %d %s (%v), expected %d", id, response.StatusCode, raw, err, want)
		}
		var result relayInvitationUseResult
		if want == http.StatusOK && json.Unmarshal(raw, &result) != nil {
			t.Fatalf("invalid redeem reply: %s", raw)
		}
		return result
	}
	binding, err := relayTLSStateBinding(pinned.connection.ConnectionState())
	if err != nil {
		t.Fatal(err)
	}
	redeem(pinned, "a", token, other, otherKey.device, binding, http.StatusForbidden)
	redeem(pinned, "a", second, target, targetKey.device, binding, http.StatusForbidden)
	redeem(pinned, "a", token, target, targetKey.device, [32]byte{}, http.StatusForbidden)
	gate.runtime.store.relayEffectFence().Lock()
	gate.pausedIngress = &relayIngressPausePolicy{maxResponseBytes: 32}
	gate.runtime.store.relayEffectFence().Unlock()
	redeem(pinned, "a", token, target, targetKey.device, binding, http.StatusServiceUnavailable)
	requireOperator(relayInvitationDropPath, signed(false, "6", "b", other.profileID, second), http.StatusOK, &head)
	gate.runtime.store.relayEffectFence().Lock()
	gate.pausedIngress = nil
	gate.runtime.store.relayEffectFence().Unlock()
	requireOperator(relayInvitationMakePath, signed(true, "7", "c", other.profileID, third), http.StatusOK, &head)
	// An existing invitation keeps its confirmed terms after a cap change.
	// A new invitation with the same lifetime is refused at creation.
	head, err = gate.change(ctx, strings.Repeat("d", 64), func(ctx context.Context, tx *sql.Tx) error {
		return gate.writeGrantLifetimePolicy(ctx, tx, (10 * time.Minute).Milliseconds())
	})
	if err != nil {
		t.Fatal(err)
	}
	requireOperator(relayInvitationMakePath, signed(true, "e", "d", target.profileID, [32]byte{54}), http.StatusForbidden, nil)
	first := redeem(pinned, "a", token, target, targetKey.device, binding, http.StatusOK)
	// Admission must not revoke the issuer's operator authority while the
	// managed Host advances to the next confirmed head.
	requireOperator(relayOperatorAccessPath, nil, http.StatusOK, &access)
	requireOperator(relayOperatorHealthPath, nil, http.StatusOK, nil)
	secondPeer := openPinned(ctx)
	secondPeer.endpoint = strings.TrimSuffix(secondPeer.endpoint, relayMailboxHTTPPath) + relayInvitationUsePath
	secondBinding, err := relayTLSStateBinding(secondPeer.connection.ConnectionState())
	if err != nil {
		t.Fatal(err)
	}
	redeem(secondPeer, "a", token, target, targetKey.device, binding, http.StatusForbidden)
	if retry := redeem(secondPeer, "a", token, target, targetKey.device, secondBinding, http.StatusOK); retry != first ||
		first.GrantID != strings.Repeat("a", 64) || first.GrantExpiresMS != stamp.Add(time.Hour).UnixMilli() {
		t.Fatalf("fresh retry did not return the same live grant: %+v, %+v", first, retry)
	}
	redeem(secondPeer, "b", second, other, otherKey.device, secondBinding, http.StatusForbidden)
	redeem(secondPeer, "c", third, other, otherKey.device, secondBinding, http.StatusTooManyRequests)
	mailboxPeer := openPinned(ctx)
	mailboxBinding, err := relayTLSStateBinding(mailboxPeer.connection.ConnectionState())
	if err != nil {
		t.Fatal(err)
	}
	frame, err := relayRosterPublicationFrame(fixture.scope, first.GrantID, target.head, mailboxBinding)
	if err != nil {
		t.Fatal(err)
	}
	var publication relayRosterPublicationResult
	readRelayAttachmentHTTPTestResponse(t, mailboxPeer.post(t, ctx, map[string]any{"op": "publishRoster", "grantId": first.GrantID,
		"roster": target.proof, "signature": b64.EncodeToString(ed25519.Sign(targetKey.device, frame))}), http.StatusOK, &publication)
	if publication.RosterHead != target.head {
		t.Fatalf("ordinary roster publication did not use the admission grant: %+v", publication)
	}
	claim := relaySessionClaim{ProfileID: target.profileID, DeviceID: target.proof.Approval.WriterDevice,
		RosterHead: target.head, Scopes: relayRequestReceive}
	var challenge struct{ Challenge relayDeviceChallenge }
	readRelayAttachmentHTTPTestResponse(t, mailboxPeer.post(t, ctx, map[string]any{"op": "begin", "profileId": claim.ProfileID,
		"deviceId": claim.DeviceID, "rosterHead": claim.RosterHead, "scopes": claim.Scopes}), http.StatusOK, &challenge)
	device := challenge.Challenge
	sessionFrame, err := (relaySessionChallenge{Scope: fixture.scope, RuntimeID: device.RuntimeID, Claim: claim, Nonce: device.Nonce,
		IssuedMS: device.IssuedMS, ExpiresMS: device.ExpiresMS, binding: mailboxBinding}).frame()
	if err != nil {
		t.Fatal(err)
	}
	var session struct{ Credential string }
	readRelayAttachmentHTTPTestResponse(t, mailboxPeer.post(t, ctx, map[string]any{"op": "finish", "nonce": device.Nonce,
		"signature": b64.EncodeToString(ed25519.Sign(targetKey.device, sessionFrame))}), http.StatusOK, &session)
	if session.Credential == "" {
		t.Fatal("ordinary Relay session did not open for the newly admitted recipient")
	}
	assign("8", 2, relayOperatorMutationScopes)
	redeem(secondPeer, "c", third, other, otherKey.device, secondBinding, http.StatusForbidden)
	redeem(secondPeer, "a", token, target, targetKey.device, secondBinding, http.StatusOK)
	reset := gate.authority
	reset.scope.GenerationID = strings.Repeat("f", 64)
	genesis, err := planRelayGenesis(ctx, reset.scope, strings.Repeat("9", 64))
	if err != nil {
		t.Fatal(err)
	}
	if err := reset.resetGeneration(ctx, fixture.scope, genesis); err != nil {
		t.Fatal(err)
	}
	var retained int
	if err := reset.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM main.relay_admission_invitations`).Scan(&retained); err != nil || retained != 0 {
		t.Fatalf("reset kept invitation authority: %d %v", retained, err)
	}
	if err := reset.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM main.relay_grant_lifetime_policy`).Scan(&retained); err != nil || retained != 0 {
		t.Fatalf("reset kept the prior generation room policy: %d %v", retained, err)
	}
}
