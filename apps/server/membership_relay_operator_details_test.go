//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestProtectedRelayOperatorProfileDetailsAreScopedAndMeasured(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx, gate := t.Context(), fixture.gate
	policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
	gate.operatorAccess = &policy
	stamp := fixture.clock
	key := newTestMemberSigner(33)
	proof := signTestRelayRoster(t, key.root, key.device, verifiedRelayRoster{}, stamp)
	roster := verifiedTestRelayRoster(t, proof)
	profileID := roster.profileID
	unmeasuredID := strings.Repeat("d", 64)
	missingID := strings.Repeat("e", 64)
	deadline := stamp.Add(time.Hour)
	var binding relaypolicy.RelayOperatorBinding
	if _, err := gate.change(ctx, strings.Repeat("1", 64), func(ctx context.Context, tx *sql.Tx) error {
		if err := relaypolicy.EnsureRelayOperatorSchema(ctx, tx); err != nil {
			return err
		}
		var err error
		binding, err = fixture.runtime.store.relayOperatorBinding(ctx, tx, fixture.scope, fixture.member.DeviceID)
		if err != nil {
			return err
		}
		if _, _, err := relaypolicy.SetRelayOperatorScopes(ctx, tx, binding, 0, relaypolicy.RelayOperatorView); err != nil {
			return err
		}
		if err := relaypolicy.EnsureGrantActivitySchema(ctx, tx); err != nil {
			return err
		}
		for grant, profile := range map[string]string{"primary": profileID, "unmeasured": unmeasuredID, "retired": profileID} {
			if err := relaypolicy.IssueGrant(ctx, tx, stamp.Add(-time.Minute), policy, relaypolicy.GrantRequest{
				ID: grant, ProfileID: profile, Source: relaypolicy.OperatorGrant, ExpiresAt: deadline,
			}); err != nil {
				return err
			}
		}
		if _, err := relaypolicy.StoreGrantActivity(ctx, tx, fixture.scope, stamp, profileID, "primary",
			relaypolicy.GrantActivity{ConnectedMS: stamp.Add(-time.Second).UnixMilli()}); err != nil {
			return err
		}
		if _, err := relaypolicy.StoreGrantActivity(ctx, tx, fixture.scope, stamp, profileID, "retired",
			relaypolicy.GrantActivity{SentMS: stamp.UnixMilli()}); err != nil {
			return err
		}
		if _, err := relaypolicy.RevokeGrantLineage(ctx, tx, stamp, "retired"); err != nil {
			return err
		}
		_, err = observeRelayRoster(ctx, tx, fixture.scope, profileID, stamp, 15*time.Minute, 4, proof,
			func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
				return nil
			})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	deviceKey := [32]byte(key.device.Public().(ed25519.PublicKey))
	claim := relaySessionClaim{ProfileID: profileID, DeviceID: proof.Record.Devices[0].DeviceID, RosterHead: roster.head, Scopes: relayDirectReceive}
	gate.runtime.authorize = func(_ context.Context, _ membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
		subject relaySessionClaim, operation relayRequestScope, _ time.Time) (relaySessionAuthority, error) {
		if subject != claim || operation != relayDirectReceive {
			return relaySessionAuthority{}, errRelaySessionDenied
		}
		return relaySessionAuthority{Scope: scope, GrantID: "primary", DeviceKey: deviceKey, Allowed: operation, ExpiresMS: deadline.UnixMilli()}, nil
	}
	entry := relaySessionEntry{Claim: claim, GrantID: "primary", DeviceKey: deviceKey, IssuedMS: stamp.UnixMilli(), ExpiresMS: deadline.UnixMilli()}
	gate.runtime.active[[32]byte{1}] = entry
	stale := entry
	stale.GrantID = "retired"
	gate.runtime.active[[32]byte{2}] = stale
	gate.grantActivity = &relayGrantActivityBuffer{pending: map[relayGrantActivityKey]relaypolicy.GrantActivity{
		{profileID, "primary"}: {SentMS: stamp.UnixMilli()},
	}}
	server, _ := newRelayAttachmentHTTPTestServer(t, newProtectedRelayOperatorHTTP(fixture.runtime, gate))
	call := func(method, path, profile string, want int) (*http.Response, []byte) {
		t.Helper()
		var input []byte
		if method == http.MethodPost {
			input, _ = json.Marshal(map[string]string{"profileId": profile})
		}
		request, err := http.NewRequestWithContext(ctx, method, server.URL+path, bytes.NewReader(input))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+fixture.member.Token)
		if method == http.MethodPost {
			request.Header.Set("Content-Type", "application/json")
		}
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		raw, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != want {
			t.Fatalf("%s: %d %s, expected %d, error %v", path, response.StatusCode, raw, want, err)
		}
		return response, raw
	}
	response, _ := call(http.MethodGet, relayOperatorAccessPath, "", http.StatusOK)
	if response.Header.Get("PawTalk-Relay-Operator-Profile-Details") != "v1" {
		t.Fatal("no profile details capability")
	}
	_, denied := call(http.MethodPost, relayOperatorDetailsPath, profileID, http.StatusForbidden)
	head, err := gate.change(ctx, strings.Repeat("2", 64), func(ctx context.Context, tx *sql.Tx) error {
		_, _, err := relaypolicy.SetRelayOperatorScopes(ctx, tx, binding, 1, relayOperatorReadScopes)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	_, unknown := call(http.MethodPost, relayOperatorDetailsPath, missingID, http.StatusForbidden)
	if !bytes.Equal(unknown, denied) {
		t.Fatal("unknown and unauthorized targets must have the same denial")
	}
	_, raw := call(http.MethodPost, relayOperatorDetailsPath, profileID, http.StatusOK)
	var measured relayOperatorProfileDetails
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &measured) != nil || json.Unmarshal(raw, &fields) != nil || len(fields) != 6 ||
		measured.ProfileID != profileID || measured.Head != head || measured.DeviceCount == nil || *measured.DeviceCount != 1 ||
		measured.Connections == nil || *measured.Connections != 1 || measured.LastActivityAtMS != stamp.Add(-time.Second).UnixMilli() ||
		bytes.Contains(raw, []byte(claim.DeviceID)) || bytes.Contains(raw, []byte("primary")) || bytes.Contains(raw, []byte("retired")) {
		t.Fatalf("unexpected exact observation: %s", raw)
	}
	_, raw = call(http.MethodPost, relayOperatorDetailsPath, unmeasuredID, http.StatusOK)
	measured = relayOperatorProfileDetails{}
	if json.Unmarshal(raw, &measured) != nil || measured.DeviceCount != nil || measured.LastActivityAtMS != 0 ||
		measured.Connections == nil || *measured.Connections != 0 {
		t.Fatalf("missing observations were replaced with invented measurements: %s", raw)
	}
}
