//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestProtectedRelayOperatorLifetimeCapsNewAdmissions(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx, gate := t.Context(), fixture.gate
	stamp := fixture.clock
	policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
	gate.operatorAccess = &policy
	profile := strings.Repeat("f", 64)
	priorGrant := relaypolicy.GrantRequest{ID: "preexisting", ProfileID: profile, Source: relaypolicy.OperatorGrant, ExpiresAt: stamp.Add(4 * time.Hour)}
	var binding relaypolicy.RelayOperatorBinding
	assign := func(op string, revision int64, scopes relaypolicy.RelayOperatorScopes) relayHostAuthorityHead {
		t.Helper()
		head, err := gate.change(ctx, strings.Repeat(op, 64), func(ctx context.Context, tx *sql.Tx) error {
			if revision == 0 {
				if err := relaypolicy.EnsureRelayOperatorSchema(ctx, tx); err != nil {
					return err
				}
				if err := relaypolicy.IssueGrant(ctx, tx, stamp, policy, priorGrant); err != nil {
					return err
				}
			}
			var err error
			binding, err = fixture.runtime.store.relayOperatorBinding(ctx, tx, fixture.scope, fixture.member.DeviceID)
			if err != nil {
				return err
			}
			_, _, err = relaypolicy.SetRelayOperatorScopes(ctx, tx, binding, revision, scopes)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return head
	}
	room, _ := newRelayAttachmentHTTPTestServer(t, newProtectedRelayOperatorHTTP(fixture.runtime, gate))
	call := func(path string, input map[string]any, want int, output any) http.Header {
		t.Helper()
		method := http.MethodGet
		var payload []byte
		if input != nil {
			method = http.MethodPost
			var err error
			payload, err = json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
		}
		request, err := http.NewRequestWithContext(ctx, method, room.URL+path, bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+fixture.member.Token)
		if input != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		response, err := room.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != want {
			t.Fatalf("%s: %d, want %d", path, response.StatusCode, want)
		}
		if output != nil {
			if err := json.NewDecoder(response.Body).Decode(output); err != nil {
				t.Fatal(err)
			}
		}
		return response.Header
	}
	call(relayOperatorLifetimePath, nil, http.StatusForbidden, nil)
	assign("1", 0, relayOperatorMutationScopes)
	call(relayOperatorLifetimePath, nil, http.StatusForbidden, nil)
	head := assign("2", 1, relayOperatorLifetimeScopes)
	capability := call(relayOperatorAccessPath, nil, http.StatusOK, nil)
	if capability.Get("PawTalk-Relay-Operator-Policy") != "grant-lifetime-v1" {
		t.Fatal("operator policy capability absent")
	}
	var current relayGrantLifetimePolicy
	call(relayOperatorLifetimePath, nil, http.StatusOK, &current)
	if current.Head != head || current.ConfiguredMS != 0 || current.HostMaxMS != policy.Grants.MaxLifetime.Milliseconds() ||
		current.EffectiveMaxMS != current.HostMaxMS {
		t.Fatalf("incorrect inherited policy: %+v", current)
	}
	signed := func(op string, maxMS int64) map[string]any {
		t.Helper()
		until := stamp.Add(30 * time.Second).UnixMilli()
		operation := strings.Repeat(op, 64)
		intent := relayOperatorLifetimeIntent{serverID: fixture.runtime.serverID, actor: binding, head: head,
			operation: operation, maximumMS: maxMS, untilMS: until}
		frame, err := intent.frame()
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"serverId": intent.serverID, "cutoverDigest": binding.CutoverDigest, "relayId": binding.Room.RelayID,
			"generationId": binding.Room.GenerationID, "originalProfileId": binding.OriginalProfileID, "effectiveProfileId": binding.EffectiveProfileID,
			"deviceId": binding.DeviceID, "headOperation": head.Operation, "headDigest": head.Digest, "headRevision": head.Revision,
			"operationId": operation, "maxGrantLifetimeMs": maxMS, "validUntilMs": until,
			"signature": b64.EncodeToString(ed25519.Sign(fixture.communityKey.device, frame))}
	}
	call(relayOperatorLifetimeSetPath, signed("3", current.HostMaxMS+1), http.StatusBadRequest, nil)
	capMS := (30 * time.Minute).Milliseconds()
	modified := signed("4", capMS)
	modified["maxGrantLifetimeMs"] = capMS + 1
	call(relayOperatorLifetimeSetPath, modified, http.StatusForbidden, nil)
	request := signed("4", capMS)
	call(relayOperatorLifetimeSetPath, request, http.StatusOK, &head)
	call(relayOperatorLifetimeSetPath, request, http.StatusConflict, nil)
	call(relayOperatorLifetimePath, nil, http.StatusOK, &current)
	if current.Head != head || current.ConfiguredMS != capMS || current.EffectiveMaxMS != capMS {
		t.Fatalf("narrowing did not advance exact authority: %+v", current)
	}
	if expiry, err := relaypolicy.ActiveGrantExpiry(ctx, fixture.runtime.store.db, stamp.UnixMilli(), profile, priorGrant.ID); err != nil || expiry != priorGrant.ExpiresAt.UnixMilli() {
		t.Fatalf("existing grant changed under policy narrowing: %d %v", expiry, err)
	}
	changeExpiry := func(op string, grantID string, expected, expires time.Time) (relayHostAuthorityHead, error) {
		return gate.changeRelayGrantExpiry(ctx, relayGrantExpiryIntent{Scope: fixture.scope, ExpectedHead: head,
			Operation: strings.Repeat(op, 64), ProfileID: profile, Change: relaypolicy.GrantExpiryChange{
				GrantID: grantID, ExpectedExpiresAt: expected, ExpiresAt: expires,
			}}, policy.Grants, func(context.Context, *sql.Tx, relayGrantExpiryIntent) error { return nil })
	}
	if _, err := changeExpiry("5", priorGrant.ID, priorGrant.ExpiresAt, stamp.Add(5*time.Hour)); !errors.Is(err, relaypolicy.ErrGrantLifetime) {
		t.Fatalf("extension of a preexisting longer grant was not capped: %v", err)
	}
	shortened, err := changeExpiry("6", priorGrant.ID, priorGrant.ExpiresAt, stamp.Add(3*time.Hour))
	if err != nil {
		t.Fatalf("shortening a preexisting longer grant failed: %v", err)
	}
	head = shortened
	requestIssue := relayOperatorMutationIntent{kind: relayOperatorIssueGrant, scope: fixture.scope, profile: profile,
		operation: strings.Repeat("7", 64), expectedHead: head, grant: strings.Repeat("5", 64), expiresMS: stamp.Add(time.Hour).UnixMilli()}
	checkIssue := func(intent relayOperatorMutationIntent) error {
		_, err := gate.changeRelayOperatorAuthority(ctx, intent, func(context.Context, *sql.Tx) error { return nil })
		return err
	}
	if err := checkIssue(requestIssue); !errors.Is(err, relaypolicy.ErrGrantLifetime) {
		t.Fatalf("long new direct grant was not refused by writer: %v", err)
	}
	requestIssue.expiresMS = stamp.Add(15 * time.Minute).UnixMilli()
	if err := checkIssue(requestIssue); err != nil {
		t.Fatalf("short new grant was refused: %v", err)
	}
	call(relayOperatorLifetimePath, nil, http.StatusOK, &current)
	head = current.Head
	if _, err := changeExpiry("9", requestIssue.grant, time.UnixMilli(requestIssue.expiresMS), stamp.Add(time.Hour)); !errors.Is(err, relaypolicy.ErrGrantLifetime) {
		t.Fatalf("short issuance followed by extension bypassed the room cap: %v", err)
	}
	call(relayOperatorLifetimeSetPath, signed("8", 0), http.StatusOK, &head)
	call(relayOperatorLifetimePath, nil, http.StatusOK, &current)
	if current.Head != head || current.ConfiguredMS != 0 || current.EffectiveMaxMS != current.HostMaxMS {
		t.Fatalf("clearing did not restore inherited policy: %+v", current)
	}
}
