//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestLinuxF8IssuerRequiresQABuildExactHostPlanAndGuard(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	binding := relayHostBinding{Project: fixture.gate.project, RelayID: fixture.scope.RelayID,
		Generation: fixture.scope.GenerationID, RuntimeID: strings.Repeat("3", 32)}
	scope := relayCommunityAuthorityScope{Project: binding.Project, ServerID: fixture.runtime.serverID,
		CutoverDigest: fixture.runtime.cutoverDigest, RelayID: binding.RelayID, GenerationID: binding.Generation}
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(public)
	t.Setenv(friendDecisionIssuerPublicEnv, encoded)
	plan := communityDisclosureLaunchPlan{Scope: scope, IssuerPublicKey: encoded}
	setPlan := func(value communityDisclosureLaunchPlan) {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv(communityDisclosureLaunchPlanEnv, string(raw))
	}
	setPlan(plan)
	fixture.gate.authority.protocol = 8
	var secret [32]byte
	secret[0] = 9
	exchange := func(context.Context, []byte) ([]byte, error) { return nil, errFriendDecisionHostClient }
	newHandler := func() *relayMailboxHTTPHandler {
		return &relayMailboxHTTPHandler{mailbox: relayDeviceMailbox{gate: fixture.gate,
			friendRequests: &relayFriendRequestPolicy{}}}
	}
	qualify := func(handler *relayMailboxHTTPHandler, guard bool) error {
		return attachQualifiedLinuxF8Issuer(t.Context(), fixture.runtime.store, binding,
			secret, exchange, handler, guard)
	}
	positive := newHandler()
	err = qualify(positive, true)
	if relayF8IssuerQAQualified && relayStockCommonCommunityNativeQualified {
		if err != nil || !positive.mailbox.friendDecisionHostObservationEnabled() ||
			positive.mailbox.friendDecisionV7LeaseQuery == nil {
			t.Fatalf("qualified exact F8 issuer was not connected: %v", err)
		}
	} else if err == nil || positive.mailbox.friendDecisionHostObserve != nil ||
		positive.mailbox.friendDecisionV7Qualified {
		t.Fatal("ordinary build activated F8 Host issuer")
	}
	for _, candidate := range []struct {
		name  string
		guard bool
		plan  communityDisclosureLaunchPlan
	}{
		{"closed guard", false, plan},
		{"wrong key", true, communityDisclosureLaunchPlan{Scope: scope,
			IssuerPublicKey: base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))}},
		{"wrong scope", true, communityDisclosureLaunchPlan{Scope: relayCommunityAuthorityScope{
			Project: scope.Project, ServerID: scope.ServerID, CutoverDigest: scope.CutoverDigest,
			RelayID: scope.RelayID, GenerationID: strings.Repeat("f", 64)}, IssuerPublicKey: encoded}},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			setPlan(candidate.plan)
			handler := newHandler()
			if qualify(handler, candidate.guard) == nil || handler.mailbox.friendDecisionHostObserve != nil ||
				handler.mailbox.friendDecisionV7Qualified {
				t.Fatal("unqualified F8 issuer was connected")
			}
		})
	}
}
