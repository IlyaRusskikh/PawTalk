//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestProtectedRelayOperatorGrantActionsPreserveExactLineages(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx, gate := t.Context(), fixture.gate
	stamp := fixture.clock
	gate.operations = newRelayOperations(stamp)
	policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
	policy.Grants.ActivePerProfile = 2
	gate.operatorAccess = &policy
	var observations atomic.Int64
	observe := gate.observe
	gate.observe = func(ctx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
		observations.Add(1)
		return observe(ctx, request)
	}
	server := httptest.NewTLSServer(newProtectedRelayOperatorHTTP(fixture.runtime, gate))
	defer server.Close()
	call := func(method, path string, body any) (int, []byte, http.Header) {
		t.Helper()
		var data []byte
		if body != nil {
			var err error
			data, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
		}
		request, err := http.NewRequestWithContext(ctx, method, server.URL+path, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+fixture.member.Token)
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		raw, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, raw, response.Header
	}
	deny := func(path string, body any, status int, code string) {
		t.Helper()
		actual, raw, _ := call(http.MethodPost, path, body)
		if actual != status || !bytes.Contains(raw, []byte(`"code":"`+code+`"`)) {
			t.Fatalf("%s: expected %d %s, got %d %s", path, status, code, actual, raw)
		}
	}
	deny(relayOperatorIssuePath, map[string]string{}, http.StatusForbidden, "RELAY_OPERATOR_DENIED")
	if observations.Load() != 0 {
		t.Fatal("an unassigned Community owner reached Host authority")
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
	assign("1", 0, relaypolicy.RelayOperatorView|relaypolicy.RelayOperatorUsersManage)
	deny(relayOperatorIssuePath, map[string]string{}, http.StatusForbidden, "RELAY_OPERATOR_DENIED")
	assign("2", 1, relayOperatorMutationScopes)
	target, dependent := strings.Repeat("a", 64), strings.Repeat("b", 64)
	deadline := stamp.Add(time.Hour)
	lineage := relaypolicy.GrantRequest{ID: "operator-parent", ProfileID: target, Source: relaypolicy.OperatorGrant,
		ExpiresAt: deadline, DelegationDepth: 2}
	child := relaypolicy.GrantRequest{ID: "operator-child", ProfileID: dependent, Source: relaypolicy.DelegatedGrant,
		ParentID: lineage.ID, IssuerProfileID: target, ExpiresAt: deadline.Add(-time.Minute)}
	independent := relaypolicy.GrantRequest{ID: "independent-child", ProfileID: dependent, Source: relaypolicy.OperatorGrant, ExpiresAt: deadline}
	if _, err := gate.change(ctx, strings.Repeat("3", 64), func(ctx context.Context, tx *sql.Tx) error {
		for _, grant := range []relaypolicy.GrantRequest{lineage, child, independent} {
			if err := relaypolicy.IssueGrant(ctx, tx, stamp, policy, grant); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Give the soon-to-be-revoked basis a broker-accepted packet. Grant
	// administration must neither acknowledge it nor delete/release it.
	packet := relaypolicy.DeviceEnvelope{DeviceEnvelopeAddress: relaypolicy.DeviceEnvelopeAddress{
		DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{SenderID: target, SenderDeviceID: "target-device", EnvelopeID: "accepted-packet"},
		RecipientID:       dependent, RecipientDeviceID: "dependent-device"},
		SenderGrantID: lineage.ID, RecipientGrantID: independent.ID, ExpiresAt: deadline.Add(-time.Minute), Ciphertext: []byte("fixture")}
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, err := relaypolicy.ReserveDeviceEnvelope(ctx, tx, fixture.scope, stamp,
			relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 32, MaxReservedBytes: 64, MaxReservations: 4}, packet)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	broker := &relayDeviceMailboxTestBroker{}
	sequence, err := relaypolicy.PublishDeviceEnvelope(ctx, gate.authority.db, broker, fixture.scope,
		func() time.Time { return stamp }, packet)
	if err != nil || sequence == 0 {
		t.Fatalf("fixture did not publish the exact packet: %d %v", sequence, err)
	}
	var access relayOperatorAccessReply
	if code, raw, headers := call(http.MethodGet, relayOperatorAccessPath, nil); code != http.StatusOK ||
		json.Unmarshal(raw, &access) != nil || headers.Get("PawTalk-Relay-Operator-Actions") != "issue,revoke,ban" {
		t.Fatalf("qualified operator access did not advertise actions: %d %s %v", code, raw, headers)
	}
	head := access.Head
	signingUntil := access.ObservedAtMS + 30_000
	signed := func(kind relayOperatorMutation, operation string, expected relayHostAuthorityHead, profile, grant string,
		expiresMS, revision int64, banned bool, signer ed25519.PrivateKey) map[string]any {
		t.Helper()
		body := map[string]any{
			"serverId": access.ServerID, "cutoverDigest": access.CutoverDigest, "relayId": access.RelayID,
			"generationId": access.GenerationID, "originalProfileId": access.OriginalProfileID,
			"effectiveProfileId": access.EffectiveProfileID, "deviceId": access.DeviceID, "headOperation": expected.Operation,
			"headDigest": expected.Digest, "headRevision": expected.Revision, "operationId": strings.Repeat(operation, 64),
			"profileId": profile, "validUntilMs": signingUntil,
		}
		arguments := []string{"", access.ServerID, access.CutoverDigest, access.RelayID, access.GenerationID, access.OriginalProfileID,
			access.EffectiveProfileID, access.DeviceID, expected.Operation, expected.Digest, strconv.FormatInt(expected.Revision, 10),
			strings.Repeat(operation, 64), profile}
		switch kind {
		case relayOperatorIssueGrant:
			arguments[0] = "pawtalk-protected-relay-grant-issue-v1"
			arguments = append(arguments, grant, strconv.FormatInt(expiresMS, 10))
			body["grantId"], body["expiresAtMs"] = grant, expiresMS
		case relayOperatorRevokeGrant:
			arguments[0] = "pawtalk-protected-relay-grant-revoke-v1"
			arguments = append(arguments, grant, strconv.FormatInt(expiresMS, 10))
			body["grantId"], body["expectedExpiresAtMs"] = grant, expiresMS
		case relayOperatorSetBan:
			arguments[0] = "pawtalk-protected-relay-profile-ban-v1"
			arguments = append(arguments, strconv.FormatInt(revision, 10), strconv.FormatBool(banned))
			body["expectedBanRevision"], body["banned"] = revision, banned
		}
		frame, err := signatureFrame(append(arguments, strconv.FormatInt(signingUntil, 10))...)
		if err != nil {
			t.Fatal(err)
		}
		body["signature"] = b64.EncodeToString(ed25519.Sign(signer, frame))
		return body
	}
	apply := func(path string, body map[string]any) {
		t.Helper()
		var successor relayHostAuthorityHead
		if code, raw, _ := call(http.MethodPost, path, body); code != http.StatusOK || json.Unmarshal(raw, &successor) != nil ||
			successor.Revision != head.Revision+1 || successor.Operation != body["operationId"] {
			t.Fatalf("%s did not attest exact successor: %d %s", path, code, raw)
		}
		head = successor
	}
	readBan := func(revision int64, banned bool) {
		t.Helper()
		var result relayOperatorProfileStatus
		if code, raw, _ := call(http.MethodPost, relayOperatorStatusPath, map[string]string{"profileId": target}); code != http.StatusOK ||
			json.Unmarshal(raw, &result) != nil || result.Head != head || result.ProfileID != target ||
			result.BanRevision != revision || result.Banned != banned {
			t.Fatalf("ban status: %d %s", code, raw)
		}
	}
	readBan(0, false)
	newGrant := strings.Repeat("c", 64)
	issue := signed(relayOperatorIssueGrant, "4", head, target, newGrant, deadline.UnixMilli(), 0, false, fixture.communityKey.device)
	before := observations.Load()
	for key, value := range map[string]string{"profileId": dependent, "cutoverDigest": strings.Repeat("1", 64), "deviceId": strings.Repeat("2", 64)} {
		wrong := maps.Clone(issue)
		wrong[key] = value
		deny(relayOperatorIssuePath, wrong, http.StatusForbidden, "RELAY_OPERATOR_DENIED")
	}
	wrongAction := maps.Clone(issue)
	delete(wrongAction, "expiresAtMs")
	wrongAction["expectedExpiresAtMs"] = deadline.UnixMilli()
	deny(relayOperatorRevokePath, wrongAction, http.StatusForbidden, "RELAY_OPERATOR_DENIED")
	if observations.Load() != before {
		t.Fatal("wrong scope, target or action reached Host authority")
	}
	fence := gate.runtime.store.relayEffectFence()
	fence.Lock()
	gate.pausedIngress = &relayIngressPausePolicy{maxResponseBytes: 16}
	fence.Unlock()
	deny(relayOperatorIssuePath, issue, http.StatusServiceUnavailable, "RELAY_UNAVAILABLE")
	fence.Lock()
	gate.pausedIngress = nil
	fence.Unlock()
	apply(relayOperatorIssuePath, issue)
	deny(relayOperatorIssuePath, issue, http.StatusConflict, "RELAY_OPERATOR_HEAD_CHANGED")
	otherProfile := strings.Repeat("e", 64)
	deny(relayOperatorIssuePath, signed(relayOperatorIssueGrant, "5", head, otherProfile, newGrant,
		deadline.UnixMilli(), 0, false, fixture.communityKey.device), http.StatusConflict, "RELAY_GRANT_CHANGED")
	deny(relayOperatorIssuePath, signed(relayOperatorIssueGrant, "5", head, target, strings.Repeat("d", 64),
		deadline.UnixMilli(), 0, false, fixture.communityKey.device), http.StatusTooManyRequests, "RELAY_GRANT_CAPACITY")
	deny(relayOperatorRevokePath, signed(relayOperatorRevokeGrant, "5", head, target, lineage.ID,
		deadline.UnixMilli()-1, 0, false, fixture.communityKey.device), http.StatusConflict, "RELAY_GRANT_CHANGED")
	var childSession, survivorSession, targetSession [32]byte
	childSession[0], survivorSession[0], targetSession[0] = 1, 2, 3
	gate.runtime.mu.Lock()
	gate.runtime.pending["child-pending"] = relaySessionChallenge{Claim: relaySessionClaim{ProfileID: dependent}, admissionGrantID: child.ID}
	gate.runtime.pending["surviving-pending"] = relaySessionChallenge{Claim: relaySessionClaim{ProfileID: dependent}, admissionGrantID: independent.ID}
	gate.runtime.active[childSession] = relaySessionEntry{Claim: relaySessionClaim{ProfileID: dependent}, GrantID: child.ID}
	gate.runtime.active[survivorSession] = relaySessionEntry{Claim: relaySessionClaim{ProfileID: dependent}, GrantID: independent.ID}
	gate.runtime.active[targetSession] = relaySessionEntry{Claim: relaySessionClaim{ProfileID: target}, GrantID: newGrant}
	gate.runtime.mu.Unlock()
	fence.Lock()
	gate.pausedIngress = &relayIngressPausePolicy{maxResponseBytes: 16}
	fence.Unlock()
	apply(relayOperatorRevokePath, signed(relayOperatorRevokeGrant, "5", head, target, lineage.ID,
		deadline.UnixMilli(), 0, false, fixture.communityKey.device))
	gate.runtime.mu.Lock()
	_, childAlive := gate.runtime.active[childSession]
	_, survives := gate.runtime.active[survivorSession]
	_, independentTargetAlive := gate.runtime.active[targetSession]
	_, childPending := gate.runtime.pending["child-pending"]
	_, survivesPending := gate.runtime.pending["surviving-pending"]
	gate.runtime.mu.Unlock()
	if childAlive || childPending || !survives || !survivesPending || !independentTargetAlive {
		t.Fatal("revocation did not invalidate only the revoked lineage's sessions and challenges")
	}
	ban := signed(relayOperatorSetBan, "6", head, target, "", 0, 0, true, fixture.communityKey.device)
	missing := maps.Clone(ban)
	missing["expectedBanRevision"] = nil
	deny(relayOperatorBanPath, missing, http.StatusBadRequest, "INVALID_JSON")
	apply(relayOperatorBanPath, ban)
	readBan(1, true)
	fence.Lock()
	gate.pausedIngress = nil
	fence.Unlock()
	deny(relayOperatorBanPath, signed(relayOperatorSetBan, "7", head, target, "", 0, 0, false,
		fixture.communityKey.device), http.StatusConflict, "RELAY_PROFILE_BAN_CHANGED")
	deny(relayOperatorIssuePath, signed(relayOperatorIssueGrant, "7", head, target, strings.Repeat("d", 64),
		deadline.UnixMilli(), 0, false, fixture.communityKey.device), http.StatusForbidden, "RELAY_PROFILE_BANNED")
	apply(relayOperatorBanPath, signed(relayOperatorSetBan, "7", head, target, "", 0, 1, false, fixture.communityKey.device))
	readBan(2, false)
	gate.runtime.mu.Lock()
	_, independentTargetAlive = gate.runtime.active[targetSession]
	_, survives = gate.runtime.active[survivorSession]
	gate.runtime.mu.Unlock()
	if independentTargetAlive || !survives {
		t.Fatal("ban/lift revived the banned profile or evicted an independent session")
	}
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		acked, err := relaypolicy.DeviceEnvelopeAcknowledged(ctx, tx, fixture.scope, packet.DeviceEnvelopeKey)
		if err != nil || acked || broker.deletes != 0 || broker.record == nil || broker.record.Sequence != sequence {
			t.Fatalf("operator mutation falsely acknowledged or removed a packet: %v %v", acked, err)
		}
		var retained uint64
		if err := tx.QueryRowContext(ctx, `SELECT broker_sequence FROM main.relay_device_mailbox WHERE relay_id=? AND generation_id=?
			AND sender_id=? AND sender_device_id=? AND envelope_id=?`, fixture.scope.RelayID, fixture.scope.GenerationID,
			packet.SenderID, packet.SenderDeviceID, packet.EnvelopeID).Scan(&retained); err != nil || retained != sequence {
			t.Fatalf("operator mutation changed committed mailbox sequence: %d %v", retained, err)
		}
		for _, revoked := range []struct{ profile, grant string }{{target, lineage.ID}, {dependent, child.ID}, {target, newGrant}} {
			if _, err := relaypolicy.ActiveGrantExpiry(ctx, tx, gate.clock().UnixMilli(), revoked.profile, revoked.grant); !errors.Is(err, relaypolicy.ErrGrantNotFound) {
				t.Fatalf("revoked grant %s revived: %v", revoked.grant, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	apply(relayOperatorIssuePath, signed(relayOperatorIssueGrant, "8", head, target, strings.Repeat("d", 64),
		deadline.UnixMilli(), 0, false, fixture.communityKey.device))
	// The Host approves PREPARE before the fixture advances its clock. A
	// signature expiring at that boundary must fail the second writer check.
	fence.Lock()
	signingUntil = gate.clock().UnixMilli() + 1
	transitions := fixture.transitions
	fence.Unlock()
	lateGrant := strings.Repeat("f", 64)
	deny(relayOperatorIssuePath, signed(relayOperatorIssueGrant, "9", head, otherProfile, lateGrant,
		deadline.UnixMilli(), 0, false, fixture.communityKey.device), http.StatusForbidden, "RELAY_OPERATOR_DENIED")
	fence.Lock()
	uncertain, confirmed, prepared := gate.runtime.authorityUncertain, fixture.host.confirmed, fixture.transitions
	fence.Unlock()
	var inserted bool
	if err := gate.authority.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.relay_admission_grants WHERE grant_id=?)`, lateGrant).Scan(&inserted); err != nil || inserted || !uncertain || confirmed != head || prepared != transitions+1 {
		t.Fatalf("expired intent reached commit/finalize: err=%v inserted=%t uncertain=%t", err, inserted, uncertain)
	}
}
