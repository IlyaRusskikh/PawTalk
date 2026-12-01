//go:build linux || windows

package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/access"
	"pawtalk/server/internal/relaypolicy"
)

func TestStandaloneProtectedBanKeepsRelayAuthorityCurrentOrClosesRelay(t *testing.T) {
	for _, failure := range []string{"healthy", "prepare denied", "finalize reply lost"} {
		t.Run(failure, func(t *testing.T) {
			ctx := t.Context()
			store := testMembershipStore(t)
			stamp := time.Now().Truncate(time.Millisecond)
			store.now = func() time.Time { return stamp }
			policyStore, _, owner, target := protectedTestStateWith(t, store, func(*access.State) {})
			anchor, runtime, open, _ := openScopedACLFixture(t, ctx, store, policyStore, owner, access.TextNewcomerAdmissionProjectionVersion)
			token := open(owner, 1)
			targetToken := open(target, 2)
			binding, _, secret, _ := relayHostObservationFixture()
			scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
			fixture := &relaySessionTestFixture{store: store, scope: scope}
			tx := fixture.tx(t)
			if err := relaypolicy.EnsureSchema(ctx, tx); err != nil {
				_ = tx.Rollback()
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			authority := startupRelayAuthority(store, binding)
			host := &standaloneConsentFixtureHost{t: t, secret: secret, confirmed: testRelayAuthorityGenesis(t, fixture, authority)}
			sessions, err := newManagedRelaySessionRuntime(store, binding,
				relaySessionLimits{MaxPending: 2, MaxActive: 2, ChallengeTTL: time.Second, SessionTTL: 10 * time.Second}, store.now,
				func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, relaySessionClaim, relayRequestScope, time.Time) (relaySessionAuthority, error) {
					return relaySessionAuthority{}, errRelaySessionDenied
				})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(sessions.stop)
			gate := &relayAuthorityGate{authority: authority, runtime: sessions, project: binding.Project, secret: secret,
				clock: store.now, observe: host.observe, transition: host.transition}
			profile := strings.Repeat("d", 64)
			member := relaypolicy.GrantRequest{ID: "member", ProfileID: profile, Source: relaypolicy.MembershipGrant,
				MembershipIncarnation: "member-incarnation", ExpiresAt: stamp.Add(time.Hour)}
			independent := relaypolicy.GrantRequest{ID: "independent", ProfileID: profile, Source: relaypolicy.OperatorGrant,
				ExpiresAt: member.ExpiresAt}
			policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 2, ReservedMembers: 1})
			initial, err := gate.change(ctx, strings.Repeat("e", 64), func(ctx context.Context, tx *sql.Tx) error {
				if err := relaypolicy.IssueCommunityGrant(ctx, tx, stamp, policy, 3, target.Access.EffectiveProfileID, member); err != nil {
					return err
				}
				return relaypolicy.IssueGrant(ctx, tx, stamp, policy, independent)
			})
			if err != nil {
				t.Fatal(err)
			}
			gate.transition = func(ctx context.Context, request relayHostTransitionRequest) (relayHostObservationResponse, error) {
				if failure == "prepare denied" && request.Action == relayHostPrepare {
					return relayHostObservationResponse{}, errors.New("test Host unavailable before SQLite commit")
				}
				response, err := host.transition(ctx, request)
				if failure == "finalize reply lost" && request.Action == relayHostFinalize && err == nil {
					return relayHostObservationResponse{}, errors.New("test Host response lost after SQLite commit")
				}
				return response, err
			}
			upstream, err := url.Parse("http://127.0.0.1:18446")
			if err != nil {
				t.Fatal(err)
			}
			mailbox := &relayMailboxHTTPHandler{mailbox: relayDeviceMailbox{gate: gate}}
			handler := protectedStandaloneHTTPHandler(runtime, config{}, upstream, mailbox)
			room := httptest.NewTLSServer(handler)
			defer room.Close()
			operation, reason := strings.Repeat("b", 32), "Synthetic Community ban"
			actor := owner.Access
			frame, err := signatureFrame("pawtalk-protected-member-moderation-v1", runtime.serverID, runtime.cutoverDigest,
				actor.EffectiveProfileID, actor.DeviceID, operation, anchor.Digest, access.BanPolicyMember, target.Access.EffectiveProfileID, reason, "0")
			if err != nil {
				t.Fatal(err)
			}
			input := protectedDepartureIntent{ProfileID: actor.EffectiveProfileID, DeviceID: actor.DeviceID,
				OperationID: operation, PolicyHead: anchor.Digest, Target: target.Access.EffectiveProfileID, Reason: reason,
				Signature: b64.EncodeToString(ed25519.Sign(newTestMemberSigner(1).device, frame))}
			selfhostFixtureRequest(t, room.Client(), room.URL, http.MethodGet, "/api/v3/state", targetToken, nil, http.StatusOK, nil)
			fence := store.relayEffectFence()
			fence.Lock()
			before := host.observations
			fence.Unlock()
			altered := input
			altered.Reason = "Altered without the signing device"
			selfhostFixtureRequest(t, room.Client(), room.URL, http.MethodPost, "/api/v3/moderation/member/ban", token, altered, http.StatusForbidden, nil)
			fence.Lock()
			observations := host.observations
			fence.Unlock()
			if observations != before {
				t.Fatal("an invalid Community signature reached Host authority")
			}
			for range 2 {
				var reply map[string]string
				selfhostFixtureRequest(t, room.Client(), room.URL, http.MethodPost, "/api/v3/moderation/member/ban", token, input, http.StatusOK, &reply)
				if len(reply) != 1 || reply["operationId"] != operation {
					t.Fatalf("departure changed the public receipt: %+v", reply)
				}
			}
			selfhostFixtureRequest(t, room.Client(), room.URL, http.MethodGet, "/api/v3/state", targetToken, nil, http.StatusUnauthorized, nil)
			if expiry, err := relaypolicy.ActiveGrantExpiry(ctx, store.db, stamp.UnixMilli(), profile, member.ID); err == nil || expiry != 0 {
				t.Fatalf("Community-derived Relay grant remained live: %d %v", expiry, err)
			}
			if expiry, err := relaypolicy.ActiveGrantExpiry(ctx, store.db, stamp.UnixMilli(), profile, independent.ID); err != nil || expiry != independent.ExpiresAt.UnixMilli() {
				t.Fatalf("independent Relay grant was changed by the Community ban: %d %v", expiry, err)
			}
			var head relayHostAuthorityHead
			if err := store.db.QueryRowContext(ctx, `SELECT revision,operation,digest FROM relay_server_authority WHERE id=1`).
				Scan(&head.Revision, &head.Operation, &head.Digest); err != nil {
				t.Fatal(err)
			}
			fence.Lock()
			_, _, observeErr := gate.observeCurrent(ctx)
			confirmed := host.confirmed
			fence.Unlock()
			if failure == "healthy" && (observeErr != nil || head != confirmed || head.Revision != initial.Revision+1) {
				t.Fatalf("healthy Relay lost continuity: %+v %v", head, observeErr)
			}
			if failure != "healthy" && observeErr == nil {
				t.Fatal("Relay opened while Host transition was uncertain")
			}
			if failure == "prepare denied" && (head != initial || confirmed != initial) ||
				failure == "finalize reply lost" && (head != confirmed || head.Revision != initial.Revision+1) {
				t.Fatalf("failure/replay incorrectly changed the durable checkpoint: %+v versus %+v", head, confirmed)
			}
		})
	}
}
