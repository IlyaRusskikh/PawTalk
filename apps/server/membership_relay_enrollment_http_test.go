//go:build linux || windows

package main

import (
	"bytes"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestProtectedRelayEnrollmentHTTPChecksIssuedIntentAndStandaloneRoute(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	fixture.advance = 0
	primary := fixture.member
	other := fixture.openCommunitySession()
	third := fixture.openCommunitySession()
	friends := newTestMemberSigner(65)
	proof := signTestRelayRoster(t, friends.root, friends.device, verifiedRelayRoster{}, fixture.clock)
	verified := verifiedTestRelayRoster(t, proof)
	mailbox := newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: fixture.gate}, 2).(*relayMailboxHTTPHandler)
	without, _ := newRelayAttachmentHTTPTestServer(t, protectedStandaloneHTTPHandler(fixture.runtime, config{}, nil, mailbox))
	mailbox.enrollment = &relayEnrollmentHTTPPolicy{intentTTL: time.Minute, grantTTL: time.Hour, maxPending: 2, maxPerSession: 1,
		admission: testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4, ReservedMembers: 2})}
	invalid := *mailbox.enrollment
	invalid.grantTTL = invalid.intentTTL
	if _, err := newProtectedRelayEnrollmentHTTP(fixture.runtime, fixture.gate, invalid); err == nil {
		t.Fatal("accepted an enrollment policy whose grant deadline could equal the intent deadline")
	}
	handler := protectedStandaloneHTTPHandler(fixture.runtime, config{}, nil, mailbox)
	server, _ := newRelayAttachmentHTTPTestServer(t, handler)
	plain := httptest.NewServer(handler)
	defer plain.Close()
	post := func(server *httptest.Server, method, route, token string, body any, headers http.Header, want int, output any) {
		t.Helper()
		var raw []byte
		if value, ok := body.(string); ok {
			raw = []byte(value)
		} else if body != nil {
			var err error
			raw, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
		}
		request, err := http.NewRequestWithContext(t.Context(), method, server.URL+route, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		for name, values := range headers {
			for _, value := range values {
				request.Header.Add(name, value)
			}
		}
		client := server.Client()
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		encoded, err := io.ReadAll(io.LimitReader(response.Body, 4096))
		if err != nil || response.StatusCode != want {
			t.Fatalf("%s %s status=%d want=%d body=%s error=%v", method, route, response.StatusCode, want, encoded, err)
		}
		if output != nil {
			if err := json.Unmarshal(encoded, output); err != nil {
				t.Fatal(err)
			}
		}
	}
	target := map[string]string{"relayAudience": fixture.scope.RelayID, "relayGeneration": fixture.scope.GenerationID,
		"friendsProfileId": verified.profileID, "friendsDeviceId": proof.Approval.WriterDevice, "friendsRosterHead": verified.head}
	prepare := func(token string, want int) relayEnrollmentIntent {
		t.Helper()
		var response struct{ Intent relayEnrollmentIntent }
		post(server, http.MethodPost, relayEnrollmentPreparePath, token, target, nil, want, &response)
		return response.Intent
	}
	post(without, http.MethodPost, relayEnrollmentPreparePath, primary.Token, target, nil, http.StatusNotFound, nil)
	post(without, http.MethodGet, relayEnrollmentPolicyPath, primary.Token, nil, nil, http.StatusNotFound, nil)
	post(plain, http.MethodPost, relayEnrollmentPreparePath, primary.Token, target, nil, http.StatusForbidden, nil)
	post(plain, http.MethodGet, relayEnrollmentPolicyPath, primary.Token, nil, nil, http.StatusForbidden, nil)
	post(server, http.MethodGet, relayEnrollmentPolicyPath, "", nil, nil, http.StatusUnauthorized, nil)
	post(server, http.MethodGet, relayEnrollmentPolicyPath, strings.Repeat("a", 43), nil, nil, http.StatusForbidden, nil)
	post(server, http.MethodPost, relayEnrollmentPolicyPath, primary.Token, nil, nil, http.StatusMethodNotAllowed, nil)
	post(server, http.MethodGet, relayEnrollmentPolicyPath, primary.Token, `{}`, nil, http.StatusBadRequest, nil)
	post(server, http.MethodGet, relayEnrollmentPolicyPath+"?friendsProfileId=other", primary.Token, nil, nil, http.StatusNotFound, nil)
	post(server, http.MethodGet, "/api/v3/relay/enrollment/%70olicy", primary.Token, nil, nil, http.StatusNotFound, nil)
	post(server, http.MethodGet, relayEnrollmentPolicyPath, primary.Token, nil,
		http.Header{"Forwarded": {"proto=https"}}, http.StatusForbidden, nil)
	var policy map[string]any
	post(server, http.MethodGet, relayEnrollmentPolicyPath, primary.Token, nil, nil, http.StatusOK, &policy)
	if len(policy) != 4 || policy["relayId"] != fixture.scope.RelayID || policy["generationId"] != fixture.scope.GenerationID ||
		policy["maxIntentMs"] != float64(time.Minute.Milliseconds()) || policy["maxGrantMs"] != float64(time.Hour.Milliseconds()) {
		t.Fatalf("authenticated policy did not return only the configured timing and Relay identity: %v", policy)
	}
	post(server, http.MethodGet, relayEnrollmentPreparePath, primary.Token, nil, nil, http.StatusMethodNotAllowed, nil)
	post(server, http.MethodPost, relayEnrollmentPreparePath+"?relay=other", primary.Token, target, nil, http.StatusNotFound, nil)
	post(server, http.MethodPost, "/api/v3/relay/enrollment/%70repare", primary.Token, target, nil, http.StatusNotFound, nil)
	post(server, http.MethodPost, "/api/v3/relay//enrollment/prepare", primary.Token, target, nil, http.StatusNotFound, nil)
	post(server, http.MethodPost, relayEnrollmentPreparePath, primary.Token, target,
		http.Header{"Forwarded": {"proto=https"}}, http.StatusForbidden, nil)
	post(server, http.MethodPost, relayEnrollmentPreparePath, primary.Token, target,
		http.Header{"Authorization": {"Bearer " + other.Token}}, http.StatusUnauthorized, nil)
	post(server, http.MethodPost, relayEnrollmentPreparePath, primary.Token, `{"relayAudience":"x","relayAudience":"y"}`,
		nil, http.StatusBadRequest, nil)
	post(server, http.MethodPost, relayEnrollmentPreparePath, primary.Token, strings.Repeat("x", relayEnrollmentIntentLimit+1),
		nil, http.StatusBadRequest, nil)
	intent := prepare(primary.Token, http.StatusOK)
	if !intent.valid() || intent.CommunitySessionID != primary.SessionID || intent.CommunityProfileID != primary.ProfileID ||
		intent.ExpiresAt != fixture.clock.Add(time.Minute).UnixMilli() || intent.GrantExpiresAt != fixture.clock.Add(time.Hour).UnixMilli() {
		t.Fatalf("prepare returned mismatched scope or windows: %+v", intent)
	}
	prepare(primary.Token, http.StatusTooManyRequests)
	prepare(other.Token, http.StatusOK)
	prepare(third.Token, http.StatusTooManyRequests)
	commit := func(i relayEnrollmentIntent, token string, want int) relayProtectedEnrollmentGrant {
		t.Helper()
		frame, err := i.frame()
		if err != nil {
			t.Fatal(err)
		}
		input := map[string]any{"intent": i, "roster": proof,
			"communitySignature": b64.EncodeToString(ed25519.Sign(fixture.communityKey.device, frame)),
			"friendsSignature":   b64.EncodeToString(ed25519.Sign(friends.device, frame))}
		var response relayProtectedEnrollmentGrant
		post(server, http.MethodPost, relayEnrollmentCommitPath, token, input, nil, want, &response)
		return response
	}
	commit(intent, other.Token, http.StatusForbidden)
	modified := intent
	modified.GrantExpiresAt++
	commit(modified, primary.Token, http.StatusForbidden)
	if fixture.transitions != 0 {
		t.Fatal("unissued or cross-session request reached Manager")
	}
	first := commit(intent, primary.Token, http.StatusOK)
	if first.GrantID != "member-enrollment-"+intent.Nonce || first.ExpiresAtMS != intent.GrantExpiresAt || first.Reused {
		t.Fatalf("commit returned an unexpected grant: %+v", first)
	}
	first.Reused = true
	if replay := commit(intent, primary.Token, http.StatusOK); replay != first || fixture.transitions != 2 {
		t.Fatalf("lost response did not recover the same grant: %+v, transitions=%d", replay, fixture.transitions)
	}
	fixture.clock = time.UnixMilli(intent.ExpiresAt)
	commit(intent, primary.Token, http.StatusForbidden)
	newIntent := prepare(third.Token, http.StatusOK)
	if replay := commit(newIntent, third.Token, http.StatusOK); replay != first || fixture.transitions != 2 {
		t.Fatalf("fresh session did not recover the same grant: %+v, transitions=%d", replay, fixture.transitions)
	}
	var count int
	if err := fixture.runtime.store.db.QueryRowContext(t.Context(), `SELECT count(*) FROM relay_admission_grants`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("expected exactly one grant, got %d: %v", count, err)
	}
	if _, err := loadRelayRoster(t.Context(), fixture.runtime.store.db, fixture.scope, verified.profileID); err != sql.ErrNoRows {
		t.Fatalf("enrollment published a roster outside the roster endpoint: %v", err)
	}
	fixture.host.confirmed = fixture.initial
	post(server, http.MethodGet, relayEnrollmentPolicyPath, primary.Token, nil, nil, http.StatusForbidden, nil)
}
