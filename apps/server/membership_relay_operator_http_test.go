//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestProtectedRelayOperatorExpiryHTTPBindsDeviceHeadAndAction(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx, gate := t.Context(), fixture.gate
	var observations atomic.Int64
	observe := gate.observe
	gate.observe = func(ctx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
		observations.Add(1)
		return observe(ctx, request)
	}
	admission := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
	gate.operatorAccess = &admission
	issuedAt := fixture.clock
	grant := relaypolicy.GrantRequest{ID: "test-grant", ProfileID: strings.Repeat("c", 64),
		Source: relaypolicy.OperatorGrant, ExpiresAt: issuedAt.Add(time.Hour)}
	head, err := gate.change(ctx, strings.Repeat("2", 64), func(ctx context.Context, tx *sql.Tx) error {
		if err := relaypolicy.IssueGrant(ctx, tx, issuedAt, admission, grant); err != nil {
			return err
		}
		for i := 0; i < relayGrantInventoryPageSize; i++ {
			extra := grant
			extra.ID = fmt.Sprintf("extra-%d", i)
			if err := relaypolicy.IssueGrant(ctx, tx, issuedAt, admission, extra); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := newProtectedRelayOperatorHTTP(fixture.runtime, gate)
	if handler == nil {
		t.Fatal("qualified fixture lacks operator HTTP handler")
	}
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	type exchangeResult struct {
		Code int
		Body []byte
	}
	call := func(method, path, token string, body any) exchangeResult {
		t.Helper()
		var raw []byte
		if body != nil {
			var err error
			raw, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
		}
		request, err := http.NewRequestWithContext(ctx, method, server.URL+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+token)
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		result, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return exchangeResult{Code: response.StatusCode, Body: result}
	}
	before := observations.Load()
	throttled := newProtectedRelayOperatorHTTP(fixture.runtime, gate)
	throttled.rate = newRelayRequestRate(relayRequestRateLimits{authTotal: 3, authIP: 3}, gate.clock)
	for _, status := range []int{http.StatusForbidden, http.StatusForbidden, http.StatusForbidden, http.StatusTooManyRequests} {
		request := httptest.NewRequest(http.MethodGet, relayOperatorAccessPath, nil).WithContext(ctx)
		request.TLS = &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13}
		request.Header.Set("Authorization", "Bearer "+fixture.member.Token)
		response := httptest.NewRecorder()
		throttled.ServeHTTP(response, request)
		if response.Code != status || observations.Load() != before {
			t.Fatalf("unassigned Community owner response %d, want %d, Host observations %d→%d",
				response.Code, status, before, observations.Load())
		}
	}
	assign := func(operation string, previous int64, scopes relaypolicy.RelayOperatorScopes) relayHostAuthorityHead {
		t.Helper()
		next, err := gate.change(ctx, strings.Repeat(operation, 64), func(ctx context.Context, tx *sql.Tx) error {
			if err := relaypolicy.EnsureRelayOperatorSchema(ctx, tx); err != nil {
				return err
			}
			binding, err := fixture.runtime.store.relayOperatorBinding(ctx, tx, fixture.scope, fixture.member.DeviceID)
			if err != nil {
				return err
			}
			_, _, err = relaypolicy.SetRelayOperatorScopes(ctx, tx, binding, previous, scopes)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return next
	}
	read := func(expected relayHostAuthorityHead, scopes relaypolicy.RelayOperatorScopes) relayOperatorAccessReply {
		t.Helper()
		var view relayOperatorAccessReply
		reply := call(http.MethodGet, relayOperatorAccessPath, fixture.member.Token, nil)
		if reply.Code != http.StatusOK || json.Unmarshal(reply.Body, &view) != nil || view.Head != expected ||
			view.Scopes != scopes || view.DeviceID != fixture.member.DeviceID {
			t.Fatalf("operator access response %d: %s", reply.Code, reply.Body)
		}
		return view
	}
	scopes := relaypolicy.RelayOperatorView
	head = assign("5", 0, scopes)
	view := read(head, scopes)
	if status := call(http.MethodPost, relayOperatorListPath, fixture.member.Token, map[string]string{"cursor": ""}).Code; status != http.StatusForbidden {
		t.Fatalf("operator without user scope listed grants: %d", status)
	}
	intent := relayOperatorExpiryRequest{
		serverID: view.ServerID, actor: relaypolicy.RelayOperatorBinding{
			Room: fixture.scope, CutoverDigest: view.CutoverDigest, OriginalProfileID: view.OriginalProfileID,
			EffectiveProfileID: view.EffectiveProfileID, DeviceID: view.DeviceID},
		head: view.Head, operation: strings.Repeat("3", 64), profile: grant.ProfileID, grant: grant.ID,
		expectedMS: grant.ExpiresAt.UnixMilli(), newMS: grant.ExpiresAt.Add(-time.Minute).UnixMilli(),
		untilMS: view.ObservedAtMS + 30_000,
	}
	frame, err := intent.frame()
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"serverId": intent.serverID, "cutoverDigest": intent.actor.CutoverDigest,
		"relayId": intent.actor.Room.RelayID, "generationId": intent.actor.Room.GenerationID,
		"originalProfileId": intent.actor.OriginalProfileID, "effectiveProfileId": intent.actor.EffectiveProfileID,
		"deviceId": intent.actor.DeviceID, "headRevision": intent.head.Revision, "headOperation": intent.head.Operation,
		"headDigest": intent.head.Digest, "operationId": intent.operation, "grantId": intent.grant, "profileId": intent.profile,
		"expectedExpiresAtMs": intent.expectedMS, "expiresAtMs": intent.newMS, "validUntilMs": intent.untilMS,
		"signature": b64.EncodeToString(ed25519.Sign(fixture.communityKey.device, frame)),
	}
	if status := call(http.MethodPost, relayOperatorExpiryPath, fixture.member.Token, body).Code; status != http.StatusForbidden {
		t.Fatalf("view-only operator mutation %d", status)
	}
	scopes |= relaypolicy.RelayOperatorUsersManage | relaypolicy.RelayOperatorUsersView
	head = assign("4", 1, scopes)
	view = read(head, scopes)
	list := func(cursor string) relayOperatorInventoryReply {
		t.Helper()
		reply := call(http.MethodPost, relayOperatorListPath, fixture.member.Token, map[string]string{"cursor": cursor})
		var result relayOperatorInventoryReply
		if reply.Code != http.StatusOK || json.Unmarshal(reply.Body, &result) != nil || result.Head != head {
			t.Fatalf("operator inventory response %d: %s", reply.Code, reply.Body)
		}
		return result
	}
	page := list("").Grants
	if status := call(http.MethodPost, relayOperatorListPath, fixture.member.Token, map[string]any{"cursor": nil}).Code; status != http.StatusBadRequest {
		t.Fatalf("null inventory cursor response: %d", status)
	}
	if len(page.Entries) != relayGrantInventoryPageSize || page.Next == "" {
		t.Fatalf("operator inventory did not paginate: %+v", page)
	}
	last := list(page.Next).Grants
	if len(last.Entries) != 1 || last.Entries[0].GrantID != grant.ID || last.Next != "" || last.ObservedAtMS != page.ObservedAtMS {
		t.Fatalf("operator inventory has an inconsistent continuation: %+v", last)
	}
	if err := collectRelayGrantInventory(ctx, gate, page.Next, func(context.Context, verifiedRelayHostObservation, relayGrantInventoryPage) error {
		t.Fatal("Host route accepted an operator-bound cursor")
		return nil
	}); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("operator cursor crossing privilege boundary: %v", err)
	}
	intent.head = view.Head
	frame, err = intent.frame()
	if err != nil {
		t.Fatal(err)
	}
	body["headRevision"], body["headOperation"], body["headDigest"] = head.Revision, head.Operation, head.Digest
	body["signature"] = b64.EncodeToString(ed25519.Sign(fixture.communityKey.device, frame))
	body["expiresAtMs"] = intent.newMS - 1
	if status := call(http.MethodPost, relayOperatorExpiryPath, fixture.member.Token, body).Code; status != http.StatusForbidden {
		t.Fatalf("altered authorized intent %d", status)
	}
	body["expiresAtMs"] = intent.newMS
	invalidToken := strings.Repeat("1", 43)
	before = observations.Load()
	if status := call(http.MethodPost, relayOperatorExpiryPath, invalidToken, body).Code; status != http.StatusForbidden ||
		observations.Load() != before {
		t.Fatalf("invalid bearer exposed a Host result: %d, observations %d→%d", status, before, observations.Load())
	}
	mutation := call(http.MethodPost, relayOperatorExpiryPath, fixture.member.Token, body)
	var next relayHostAuthorityHead
	if mutation.Code != http.StatusOK || json.Unmarshal(mutation.Body, &next) != nil ||
		next.Revision != head.Revision+1 || next.Operation != intent.operation || fixture.transitions != 8 {
		t.Fatalf("signed operator mutation %d: %s (%d transitions)", mutation.Code, mutation.Body, fixture.transitions)
	}
	if status := call(http.MethodPost, relayOperatorExpiryPath, fixture.member.Token, body).Code; status != http.StatusForbidden ||
		fixture.transitions != 8 {
		t.Fatalf("replayed operator mutation %d (%d transitions)", status, fixture.transitions)
	}
	if status := call(http.MethodPost, relayOperatorListPath, fixture.member.Token, map[string]string{"cursor": page.Next}).Code; status != http.StatusForbidden {
		t.Fatalf("old inventory continuation after expiry edit: %d", status)
	}
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		deadline, err := relaypolicy.ActiveGrantExpiry(ctx, tx, fixture.clock.UnixMilli(), grant.ProfileID, grant.ID)
		if err == nil && deadline != intent.newMS {
			return errors.New("expected changed deadline")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
