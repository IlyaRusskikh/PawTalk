//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayDisclosedCandidateConsentElectronNativeHTTPS(t *testing.T) {
	electron := nativeRelayElectron(t)
	testRelayMailboxClientHTTPSWithConsent(t, true, "", electron, true, "", "profile-candidate-consent")
}

func newNativeDisclosedCandidateRelay(t *testing.T, ctx context.Context, now time.Time, sender, recipient relayRosterProof) map[string]any {
	t.Helper()
	fixture := newRelayRosterTestFixture(t)
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("4", 64), GenerationID: strings.Repeat("5", 64)}
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: scope, maxRows: 32}
	genesis := testRelayAuthorityGenesis(t, fixture, authority)
	grants := map[string]string{
		verifiedTestRelayRoster(t, sender).profileID:    "https-candidate-sender-grant",
		verifiedTestRelayRoster(t, recipient).profileID: "https-candidate-recipient-grant",
	}
	mutate := func(ctx context.Context, tx *sql.Tx) error {
		for _, proof := range []relayRosterProof{sender, recipient} {
			profile := verifiedTestRelayRoster(t, proof).profileID
			if err := relaypolicy.IssueGrant(ctx, tx, now, testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4}),
				relaypolicy.GrantRequest{ID: grants[profile], ProfileID: profile, Source: relaypolicy.OperatorGrant, ExpiresAt: now.Add(time.Hour)}); err != nil {
				return err
			}
			result, err := observeRelayRoster(ctx, tx, scope, profile, now, 15*time.Minute, 4, proof,
				func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
					return nil
				})
			if err != nil {
				return err
			}
			if result != relayRosterAccepted {
				return errRelayRosterDenied
			}
		}
		return nil
	}
	head, err := authority.plan(ctx, genesis, strings.Repeat("b", 64), mutate)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.commitPrepared(ctx, genesis, head, mutate); err != nil {
		t.Fatal(err)
	}
	fixture.limits.ChallengeTTL, fixture.limits.MaxActive = 10*time.Second, 32
	runtime, err := newRelaySessionRuntime(fixture.store, scope, fixture.limits, time.Now, relayRosterSessionAuthority(
		func(_ context.Context, _ membershipIdentityQuery, asked relaypolicy.FriendCodeScope,
			claim relaySessionClaim, _ relayRequestScope, at time.Time) (relayRosterSessionWindow, error) {
			grant := grants[claim.ProfileID]
			if asked != scope || grant == "" {
				return relayRosterSessionWindow{}, errRelayRosterDenied
			}
			return relayRosterSessionWindow{Scope: scope, Head: claim.RosterHead, GrantID: grant,
				Allowed: relayDirectConsentSessionScopes, ExpiresMS: at.Add(time.Minute).UnixMilli()}, nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runtime.stop)
	_, _, secret, _ := relayHostObservationFixture()
	host := standaloneConsentFixtureHost{t: t, secret: secret, confirmed: head}
	gate := &relayAuthorityGate{authority: authority, runtime: runtime, project: "pawtalk-abcdef012345",
		secret: secret, clock: time.Now, observe: host.observe, transition: host.transition}
	broker := newRelaySignalQualificationBroker(t, ctx)
	mailbox := relayDeviceMailbox{gate: gate, broker: broker, maxTTL: time.Minute,
		authorize:       authorizeStoredRelayDirectRoute,
		limits:          relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 8192, MaxReservedBytes: 32768, MaxReservations: 4},
		rosterPublisher: &relayRosterPublisher{gate: gate, policy: relayRosterPublicationPolicy{maxWindow: time.Minute, maxStoredProfiles: 4}},
		signalPreKeys:   &relaySignalPreKeyPolicy{maxTotal: 4, maxPerDevice: 2},
		directConsent: &relayDirectConsentHTTPPolicy{maxOffers: 2,
			limits:         relayDirectConsentLimits{maxPairs: 2, challengeTTL: 15 * time.Second, maxLease: 2 * time.Minute, policy: strings.Repeat("b", 64)},
			sibling:        &relaySiblingConsentHTTPPolicy{maxCollections: 2, collectionTTL: 10 * time.Second},
			candidate:      &relayCandidateConsentPolicy{maxPending: 2, maxPendingPerProfile: 1, maxOffers: 1, ttl: time.Minute},
			signalIdentity: true, consentPreKey: true, consentReceipt: true,
		},
	}
	wire := newRelayMailboxHTTPHandler(mailbox, 4).(*relayMailboxHTTPHandler)
	var capabilities atomic.Int32
	var requests atomic.Int32
	var mu sync.Mutex
	var submissions []relayNativeResolutionTransfer
	var dropped atomic.Bool
	server, cert := newRelayAttachmentHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == relayCapabilityPath {
			capabilities.Add(1)
			wire.serveCapabilities(w, r)
			return
		}
		if r.Method != http.MethodPost {
			wire.ServeHTTP(w, r)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, relayMailboxRequestLimit+1))
		if err != nil || len(raw) > relayMailboxRequestLimit {
			http.Error(w, "invalid test request", http.StatusBadRequest)
			return
		}
		defer clear(raw)
		_ = r.Body.Close()
		r.Body = io.NopCloser(bytes.NewReader(raw))
		request, _ := readRelayMailboxHTTPRequest(bytes.NewReader(raw))
		drop := request.op == "submit" && !dropped.Swap(true)
		response := &relayFirstContactFixtureResponse{ResponseWriter: w, drop: drop}
		wire.ServeHTTP(response, r)
		if request.op == "submit" {
			mu.Lock()
			submissions = append(submissions, relayNativeResolutionTransfer{request: sha256.Sum256(raw),
				response: sha256.Sum256(response.body.Bytes()), status: response.status})
			mu.Unlock()
		}
		if requests.Add(1) <= 16 || request.op == "submit" {
			t.Logf("Relay B operation %s returned HTTP %d", request.op, response.status)
		}
		if response.discard {
			panic(http.ErrAbortHandler)
		}
	}))
	t.Cleanup(func() {
		if t.Failed() {
			return
		}
		check, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		var offers, routes int
		if err := fixture.store.db.QueryRowContext(check, `SELECT
			(SELECT count(*) FROM relay_candidate_consents WHERE relay_id=? AND generation_id=? AND terms_digest<>''),
			(SELECT count(*) FROM relay_direct_route_permissions WHERE relay_id=? AND generation_id=? AND revoked=0)`, scope.RelayID, scope.GenerationID,
			scope.RelayID, scope.GenerationID).Scan(&offers, &routes); err != nil || offers != 1 || routes != 2 || capabilities.Load() != 2 {
			t.Errorf("B holds offers=%d, directions=%d and public probes=%d: %v", offers, routes, capabilities.Load(), err)
		}
		mu.Lock()
		handoffs := append([]relayNativeResolutionTransfer(nil), submissions...)
		mu.Unlock()
		stored, err := broker.verifiedPackets(check)
		if err != nil || len(stored) != 2 || len(handoffs) != 3 || !dropped.Load() {
			t.Errorf("B holds %d ciphertexts after %d submits and one lost response: %v", len(stored), len(handoffs), err)
			return
		}
		if handoffs[0] != handoffs[1] || handoffs[0].status != http.StatusOK || handoffs[2].status != http.StatusOK || handoffs[2] == handoffs[0] {
			t.Error("B must receive an exact message retry and a distinct authenticated device receipt")
		}
	})
	pin := sha256.Sum256(cert.Certificate[0])
	return map[string]any{"origin": server.URL, "certPem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})),
		"route": map[string]string{"origin": "https://proposed-relay.pawtalk.net", "relayId": scope.RelayID,
			"generationId": scope.GenerationID, "tlsFingerprint": hex.EncodeToString(pin[:])},
		"grants": grants, "expiresAtMs": now.Add(time.Hour).UnixMilli()}
}
