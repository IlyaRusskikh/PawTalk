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
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/access"
	"pawtalk/server/internal/relaypolicy"
)

func TestStandaloneProtectedBanKeepsRelayAuthorityCurrentOrClosesRelay(t *testing.T) {
	for _, failure := range []string{"healthy", "community only", "prepare denied", "finalize reply lost", "native client"} {
		t.Run(failure, func(t *testing.T) {
			ctx := t.Context()
			store := testMembershipStore(t)
			stamp := time.Now().Truncate(time.Millisecond)
			store.now = func() time.Time { return stamp }
			policyStore, _, owner, target := protectedTestStateWith(t, store, func(*access.State) {})
			anchor, runtime, open, _ := openScopedACLFixture(t, ctx, store, policyStore, owner, access.TextNewcomerAdmissionProjectionVersion)
			token := open(owner, 1)
			otherToken := open(owner, 1)
			targetToken := open(target, 2)
			binding, _, secret, _ := relayHostObservationFixture()
			scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
			fixture := &relaySessionTestFixture{store: store, scope: scope}
			tx := fixture.tx(t)
			if _, err := tx.ExecContext(ctx, `PRAGMA user_version=`+strconv.Itoa(protectedDataSchemaVersion)+`;
				CREATE TABLE main.protected_runtime_activation (id INTEGER PRIMARY KEY CHECK(id=1),record BLOB NOT NULL) STRICT`); err != nil {
				_ = tx.Rollback()
				t.Fatal(err)
			}
			activation, err := json.Marshal(protectedActivation{ServerID: runtime.serverID, CutoverDigest: runtime.cutoverDigest})
			if err != nil {
				_ = tx.Rollback()
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO main.protected_runtime_activation(id,record) VALUES(1,?)`, activation); err != nil {
				_ = tx.Rollback()
				t.Fatal(err)
			}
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
			gate.operatorAccess = &policy
			initial, err := gate.change(ctx, strings.Repeat("e", 64), func(ctx context.Context, tx *sql.Tx) error {
				if err := relaypolicy.EnsureProfileBanSchema(ctx, tx); err != nil {
					return err
				}
				if failure != "community only" {
					if err := relaypolicy.EnsureRelayOperatorSchema(ctx, tx); err != nil {
						return err
					}
					binding, err := store.relayOperatorBinding(ctx, tx, scope, owner.Access.DeviceID)
					if err != nil {
						return err
					}
					if _, _, err := relaypolicy.SetRelayOperatorScopes(ctx, tx, binding, 0, relayOperatorMutationScopes); err != nil {
						return err
					}
				}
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
			room, certificate := newRelayAttachmentHTTPTestServer(t, handler)
			if failure == "native client" {
				checkClientModerationOffer(t, room.URL, certificate.Certificate[0], runtime, target.Access.EffectiveProfileID, profile, independent.ID)
				return
			}
			post := func(path, token string, input any, status int, output any) http.Header {
				t.Helper()
				encoded, err := json.Marshal(input)
				if err != nil {
					t.Fatal(err)
				}
				request, err := http.NewRequestWithContext(ctx, http.MethodPost, room.URL+path, bytes.NewReader(encoded))
				if err != nil {
					t.Fatal(err)
				}
				request.Header.Set("Content-Type", "application/json")
				request.Header.Set("Authorization", "Bearer "+token)
				request.Header.Set(relayModerationOfferHeader, "v1")
				response, err := room.Client().Do(request)
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				if response.StatusCode != status {
					t.Fatalf("%s got HTTP %d, want %d", path, response.StatusCode, status)
				}
				if output != nil {
					if err := json.NewDecoder(response.Body).Decode(output); err != nil {
						t.Fatal(err)
					}
				}
				return response.Header
			}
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
			var offer string
			for replay := range 2 {
				var reply map[string]string
				header := post("/api/v3/moderation/member/ban", token, input, http.StatusOK, &reply)
				if len(reply) != 1 || reply["operationId"] != operation {
					t.Fatalf("departure changed the public receipt: %+v", reply)
				}
				value := header.Get(relayModerationOfferHeader)
				if replay == 0 && failure == "healthy" {
					if !validHexID(value, 64) || value == profile || header.Get("Cache-Control") != "no-store" {
						t.Fatal("scoped operator did not receive an opaque noncacheable offer")
					}
					offer = value
				} else if value != "" {
					t.Fatal("an ineligible or repeated departure returned a Relay moderation offer")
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
			healthy := failure == "healthy" || failure == "community only"
			if healthy && (observeErr != nil || head != confirmed || head.Revision != initial.Revision+1) {
				t.Fatalf("healthy Relay lost continuity: %+v %v", head, observeErr)
			}
			if !healthy && observeErr == nil {
				t.Fatal("Relay opened while Host transition was uncertain")
			}
			if failure == "prepare denied" && (head != initial || confirmed != initial) ||
				failure == "finalize reply lost" && (head != confirmed || head.Revision != initial.Revision+1) {
				t.Fatalf("failure/replay incorrectly changed the durable checkpoint: %+v versus %+v", head, confirmed)
			}
			if offer != "" {
				request := map[string]string{"offer": offer}
				post(relayModerationOfferPath, otherToken, request, http.StatusForbidden, nil)
				var preview relayOperatorProfileStatus
				post(relayModerationOfferPath, token, request, http.StatusOK, &preview)
				if preview.ProfileID != profile || preview.Head != head || preview.BanRevision != 0 || preview.Banned {
					t.Fatalf("offer resolved to the wrong target or head: %+v", preview)
				}
				post(relayModerationOfferPath, token, request, http.StatusForbidden, nil)
				operationID := strings.Repeat("d", 64)
				until := stamp.Add(30 * time.Second).UnixMilli()
				banFrame, err := signatureFrame("pawtalk-protected-relay-profile-ban-v1", runtime.serverID, runtime.cutoverDigest,
					scope.RelayID, scope.GenerationID, owner.Access.ProfileID, actor.EffectiveProfileID, actor.DeviceID,
					preview.Head.Operation, preview.Head.Digest, strconv.FormatInt(preview.Head.Revision, 10), operationID,
					preview.ProfileID, strconv.FormatInt(preview.BanRevision, 10), "true", strconv.FormatInt(until, 10))
				if err != nil {
					t.Fatal(err)
				}
				var bannedHead relayHostAuthorityHead
				post(relayOperatorBanPath, token, map[string]any{
					"serverId": runtime.serverID, "cutoverDigest": runtime.cutoverDigest, "relayId": scope.RelayID, "generationId": scope.GenerationID,
					"originalProfileId": owner.Access.ProfileID, "effectiveProfileId": actor.EffectiveProfileID, "deviceId": actor.DeviceID,
					"headOperation": preview.Head.Operation, "headDigest": preview.Head.Digest, "headRevision": preview.Head.Revision,
					"operationId": operationID, "profileId": preview.ProfileID, "expectedBanRevision": preview.BanRevision, "banned": true,
					"validUntilMs": until, "signature": b64.EncodeToString(ed25519.Sign(newTestMemberSigner(1).device, banFrame)),
				}, http.StatusOK, &bannedHead)
				if bannedHead.Operation != operationID || bannedHead.Revision != preview.Head.Revision+1 {
					t.Fatalf("separate Relay ban did not commit exactly once: %+v", bannedHead)
				}
				if expiry, err := relaypolicy.ActiveGrantExpiry(ctx, store.db, stamp.UnixMilli(), profile, independent.ID); err == nil || expiry != 0 {
					t.Fatalf("confirmed Relay ban left the independent grant live: %d %v", expiry, err)
				}
			}
		})
	}
}

func checkClientModerationOffer(t *testing.T, base string, certificate []byte, runtime *protectedRuntime, target, profile, grant string) {
	t.Helper()
	executable := os.Getenv("PAWTALK_TEST_RELAY_OPERATOR_ELECTRON")
	if executable == "" {
		var err error
		executable, err = exec.LookPath("node")
		if err != nil {
			t.Skip("Node is required for the Windows Client wire check")
		}
	}
	fingerprint := sha256.Sum256(certificate)
	keys := newTestMemberSigner(1)
	payload, err := json.Marshal(map[string]any{
		"base": base, "certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate})),
		"fingerprint": hex.EncodeToString(fingerprint[:]), "serverId": runtime.serverID, "cutoverDigest": runtime.cutoverDigest,
		"target": target, "profileId": profile, "grantId": grant, "fixtureDirectory": t.TempDir(),
		"credentials": map[string]string{"root": hex.EncodeToString(keys.root.Seed()), "device": hex.EncodeToString(keys.device.Seed())},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	script := filepath.Join("..", "client", "windows", "tests", "protected-relay-moderation-https.cjs")
	command := exec.CommandContext(ctx, executable, script)
	command.Stdin = bytes.NewReader(payload)
	output, err := command.CombinedOutput()
	if err != nil || !bytes.Contains(output, []byte("PASS qualified Relay moderation offer")) {
		t.Fatalf("Windows Client moderation failed: %v\n%s", err, output)
	}
	t.Log(strings.TrimSpace(string(output)))
}
