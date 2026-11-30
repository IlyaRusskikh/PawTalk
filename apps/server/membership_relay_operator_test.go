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
	"net/http/httptest"
	"strings"
	"testing"

	"pawtalk/server/internal/access"
	"pawtalk/server/internal/relaypolicy"
)

func TestProtectedRelayOperatorAuthorityScopeAndEmptyCompatibility(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx := t.Context()
	gate := fixture.gate
	var owner relaypolicy.RelayOperatorBinding
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		owner, err = gate.runtime.store.relayOperatorBinding(ctx, tx, fixture.scope, fixture.member.DeviceID)
		if err != nil {
			return err
		}
		if owner.CutoverDigest != fixture.runtime.cutoverDigest || owner.OriginalProfileID != fixture.member.ProfileID ||
			owner.EffectiveProfileID != fixture.member.ProfileID {
			t.Fatalf("protected target = %+v", owner)
		}
		_, _, err = gate.RequireRelayOperator(ctx, tx, fixture.member.Token, relaypolicy.RelayOperatorUsersView)
		return err
	}); !errors.Is(err, errRelayOperatorDenied) {
		t.Fatalf("Community owner inherited Relay operator authority: %v", err)
	}
	if err := gate.withCurrent(ctx, relaypolicy.EnsureRelayOperatorSchema); err != nil {
		t.Fatalf("empty additive ledger changed legacy Host head: %v", err)
	}
	if _, err := gate.change(ctx, strings.Repeat("d", 64), func(ctx context.Context, tx *sql.Tx) error {
		_, _, err := relaypolicy.SetRelayOperatorScopes(ctx, tx, owner, 0, relaypolicy.RelayOperatorUsersView)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	renewed := fixture.openCommunitySession()
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		got, assignment, err := gate.RequireRelayOperator(ctx, tx, renewed.Token, relaypolicy.RelayOperatorUsersView)
		if err != nil || got != owner || assignment.Revision != 1 || assignment.Scopes != relaypolicy.RelayOperatorUsersView {
			t.Fatalf("exact renewed owner assignment = %+v, %+v, %v", got, assignment, err)
		}
		if _, _, err := gate.RequireRelayOperator(ctx, tx, renewed.Token, relaypolicy.RelayOperatorUsersManage); !errors.Is(err, errRelayOperatorDenied) {
			t.Fatalf("read scope authorized mutations: %v", err)
		}
		if err := requirePristineRelayState(ctx, tx); !errors.Is(err, errRelayServerAuthorityMismatch) {
			t.Fatalf("operator assignment was ignored by genesis: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rollback := errors.New("test discard reset")
	if err := gate.authorityTransaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := clearPreviousRelayState(ctx, tx, fixture.scope); err != nil {
			return err
		}
		if assignment, err := relaypolicy.ReadRelayOperator(ctx, tx, owner); err != nil || assignment.Revision != 0 {
			t.Fatalf("reset retained operator authority: %+v, %v", assignment, err)
		}
		return rollback
	}); !errors.Is(err, rollback) {
		t.Fatal(err)
	}
}

func TestProtectedRelayOperatorDeviceRevocationCommitsWithPolicy(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx := t.Context()
	gate, runtime := fixture.gate, fixture.runtime
	store := runtime.store
	resolve := runtime.resolveSession(fixture.member.Token)
	actor := access.Principal{ProfileID: fixture.member.ProfileID, DeviceID: fixture.member.DeviceID}
	community := access.NewStoreWithClock(store.db, store.now)
	otherKey := newTestMemberSigner(2).device
	otherDevice := publicKeyID(otherKey.Public().(ed25519.PublicKey))
	enroll, err := community.PreviewPolicy(ctx, resolve, access.PolicyDraft{Action: access.EnrollPolicyDevice, OperationID: strings.Repeat("a", 32),
		DeviceChange: &access.PolicyDeviceChange{DeviceID: otherDevice, PublicKey: testSigningKey(2)}})
	if err != nil {
		t.Fatal(err)
	}
	consent, err := protectedDeviceConsentFrame(runtime.serverID, actor, enroll, *enroll.DeviceChange)
	if err != nil {
		t.Fatal(err)
	}
	enroll.DeviceChange.Consent = ed25519.Sign(otherKey, consent)
	sign := func(draft access.PolicyDraft) access.PolicyDraft {
		t.Helper()
		frame, err := protectedPolicyFrame(runtime.serverID, actor, draft)
		if err != nil {
			t.Fatal(err)
		}
		draft.Signature = ed25519.Sign(fixture.communityKey.device, frame)
		return draft
	}
	if _, err := community.CommitPolicy(ctx, resolve, verifyProtectedPolicyDraft, sign(enroll)); err != nil {
		t.Fatal(err)
	}
	bindings := make(map[string]relaypolicy.RelayOperatorBinding)
	if _, err := gate.change(ctx, strings.Repeat("c", 64), func(ctx context.Context, tx *sql.Tx) error {
		if err := relaypolicy.EnsureRelayOperatorSchema(ctx, tx); err != nil {
			return err
		}
		for _, device := range []string{actor.DeviceID, otherDevice} {
			binding, err := store.relayOperatorBinding(ctx, tx, fixture.scope, device)
			if err != nil {
				return err
			}
			bindings[device] = binding
			if _, _, err := relaypolicy.SetRelayOperatorScopes(ctx, tx, binding, 0, relaypolicy.RelayOperatorView); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	revoke, err := community.PreviewPolicy(ctx, resolve, access.PolicyDraft{Action: access.RevokePolicyDevice, OperationID: strings.Repeat("b", 32),
		DeviceChange: &access.PolicyDeviceChange{DeviceID: otherDevice}})
	if err != nil {
		t.Fatal(err)
	}
	signed := sign(revoke)
	rollback := errors.New("abort after optional Relay retirement")
	rollbackWriter := community.WithRelayOperatorRetirement(func(ctx context.Context, tx *sql.Tx, profiles []string, device string) error {
		if err := store.retireProtectedRelayOperators(ctx, tx, profiles, device); err != nil {
			return err
		}
		return rollback
	})
	if _, err := rollbackWriter.CommitPolicy(ctx, resolve, verifyProtectedPolicyDraft, signed); !errors.Is(err, rollback) {
		t.Fatalf("expected simulated writer abort: %v", err)
	}
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := store.relayOperatorBinding(ctx, tx, fixture.scope, otherDevice); err != nil {
			t.Fatalf("failed policy write revoked the device: %v", err)
		}
		assignment, err := relaypolicy.ReadRelayOperator(ctx, tx, bindings[otherDevice])
		if err != nil || assignment.Revision != 1 || assignment.Retired {
			t.Fatalf("failed policy write retired the Relay assignment: %+v, %v", assignment, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	observe := gate.observe
	gate.observe = nil
	raw, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "https://pawtalk.test/api/v3/policy/commit", bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+fixture.member.Token)
	response := httptest.NewRecorder()
	runtime.handler().ServeHTTP(response, request)
	gate.observe = observe
	if response.Code != http.StatusOK {
		t.Fatalf("Community revoke with Host unavailable: %d %s", response.Code, response.Body)
	}
	if err := gate.authorityTransaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := store.relayOperatorBinding(ctx, tx, fixture.scope, otherDevice); err == nil {
			t.Fatal("revoked device still resolved as an operator target")
		}
		retired, err := relaypolicy.ReadRelayOperator(ctx, tx, bindings[otherDevice])
		if err != nil || retired != (relaypolicy.RelayOperatorAssignment{Revision: 2, Retired: true}) {
			t.Fatalf("retired binding = %+v, %v", retired, err)
		}
		owner, err := relaypolicy.ReadRelayOperator(ctx, tx, bindings[actor.DeviceID])
		if err != nil || owner != (relaypolicy.RelayOperatorAssignment{Revision: 1, Scopes: relaypolicy.RelayOperatorView}) {
			t.Fatalf("independent owner device changed: %+v, %v", owner, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := gate.withCurrent(ctx, func(context.Context, *sql.Tx) error { return nil }); err == nil {
		t.Fatal("pre-revocation Host head re-opened Relay")
	}
}
