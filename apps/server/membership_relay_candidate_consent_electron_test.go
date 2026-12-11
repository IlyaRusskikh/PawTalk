//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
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

func TestRelayNormalPawStandbySignedCapabilityElectronNativeHTTPS(t *testing.T) {
	t.Setenv("PAWTALK_QUALIFY_NORMAL_STANDBY", "1")
	testRelayMailboxClientHTTPSWithConsent(t, true, "", nativeRelayElectron(t), true, "", "profile-candidate-consent")
}

func TestRelayTestOnlyStandbySelectionElectronNativeHTTPS(t *testing.T) {
	t.Setenv("PAWTALK_QUALIFY_NORMAL_STANDBY", "1")
	t.Setenv("PAWTALK_QUALIFY_AUTO_STANDBY_TEXT", "1")
	testRelayMailboxClientHTTPSWithConsent(t, true, "", nativeRelayElectron(t), true, "", "profile-candidate-consent")
}

func TestRelayExactAutoStandbyTextElectronNativeHTTPS(t *testing.T) {
	t.Setenv("PAWTALK_QUALIFY_NORMAL_STANDBY", "1")
	t.Setenv("PAWTALK_QUALIFY_AUTO_STANDBY_TEXT", "1")
	t.Setenv("PAWTALK_QUALIFY_EXACT_AUTO_STANDBY_TEXT", "1")
	testRelayMailboxClientHTTPSWithConsent(t, true, "", nativeRelayElectron(t), true, "", "profile-candidate-consent")
}

func newNativeDisclosedCandidateRelay(t *testing.T, ctx context.Context, now time.Time, sender, recipient relayRosterProof) map[string]any {
	t.Helper()
	fixture := newRelayRosterTestFixture(t)
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("4", 64), GenerationID: strings.Repeat("5", 64)}
	qualified := os.Getenv("PAWTALK_QUALIFY_NORMAL_STANDBY") == "1"
	if qualified {
		scope = relaypolicy.FriendCodeScope{RelayID: strings.Repeat("7", 64), GenerationID: strings.Repeat("8", 64)}
	}
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: scope, maxRows: 32}
	genesis := testRelayAuthorityGenesis(t, fixture, authority)
	grants := map[string]string{
		verifiedTestRelayRoster(t, sender).profileID:    "https-candidate-sender-grant",
		verifiedTestRelayRoster(t, recipient).profileID: "https-candidate-recipient-grant",
	}
	mutate := func(ctx context.Context, tx *sql.Tx) error {
		if qualified {
			if err := ensureRelayStandbyCapabilitySchema(ctx, tx); err != nil {
				return err
			}
		}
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
	senderProfile := verifiedTestRelayRoster(t, sender).profileID
	recipientProfile := verifiedTestRelayRoster(t, recipient).profileID
	limits := relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 8192, MaxReservedBytes: 32768, MaxReservations: 32}
	// An older, fully filtered page gives the real signed cursor a reason
	// to advance before the newly submitted message can be seen.
	seed := fixture.tx(t)
	defer seed.Rollback()
	reservationTTL := time.Minute
	if qualified {
		reservationTTL = 2 * time.Minute
	}
	for i := 1; i <= relaypolicy.DeviceInboxPageLimit; i++ {
		address := relaypolicy.DeviceEnvelopeAddress{DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{
			SenderID: senderProfile, SenderDeviceID: sender.Approval.WriterDevice, EnvelopeID: fmt.Sprintf("%064x", i),
		}, RecipientID: recipientProfile, RecipientDeviceID: recipient.Approval.WriterDevice}
		if _, err := relaypolicy.ReserveDeviceEnvelope(ctx, seed, scope, now, limits, relaypolicy.DeviceEnvelope{
			DeviceEnvelopeAddress: address, SenderGrantID: grants[senderProfile], RecipientGrantID: grants[recipientProfile],
			ExpiresAt: now.Add(reservationTTL), Ciphertext: []byte("unpublished fixture reservation"),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := seed.Commit(); err != nil {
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
		limits:          limits,
		rosterPublisher: &relayRosterPublisher{gate: gate, policy: relayRosterPublicationPolicy{maxWindow: time.Minute, maxStoredProfiles: 4}},
		signalPreKeys:   &relaySignalPreKeyPolicy{maxTotal: 4, maxPerDevice: 2},
		directConsent: &relayDirectConsentHTTPPolicy{maxOffers: 2,
			limits:         relayDirectConsentLimits{maxPairs: 2, challengeTTL: 15 * time.Second, maxLease: 2 * time.Minute, policy: strings.Repeat("b", 64)},
			sibling:        &relaySiblingConsentHTTPPolicy{maxCollections: 2, collectionTTL: 10 * time.Second},
			candidate:      &relayCandidateConsentPolicy{maxPending: 2, maxPendingPerProfile: 1, maxOffers: 1, ttl: time.Minute},
			signalIdentity: true, consentPreKey: true, consentReceipt: true, standbyCapability: qualified,
		},
	}
	wire := newRelayMailboxHTTPHandler(mailbox, 4).(*relayMailboxHTTPHandler)
	var capabilities atomic.Int32
	var requests atomic.Int32
	var continued atomic.Int32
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
		// With ordinary concurrent workers, hold reads after the injected
		// lost reply until the sender has had a chance to retry. Once it
		// retries, every page and receipt uses the real mailbox handler.
		if qualified && request.op == "pending" && dropped.Load() {
			mu.Lock()
			waitingForRetry := len(submissions) < 2
			mu.Unlock()
			if waitingForRetry {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		drop := request.op == "submit" && !dropped.Swap(true)
		response := &relayFirstContactFixtureResponse{ResponseWriter: w, drop: drop}
		wire.ServeHTTP(response, r)
		if request.op == "pending" && request.cursor != nil && response.status == http.StatusOK {
			continued.Add(1)
		}
		if request.op == "submit" {
			mu.Lock()
			submissions = append(submissions, relayNativeResolutionTransfer{request: sha256.Sum256(raw),
				response: sha256.Sum256(response.body.Bytes()), status: response.status})
			mu.Unlock()
		}
		if requests.Add(1) <= 16 || request.op == "submit" ||
			(os.Getenv("PAWTALK_QUALIFY_EXACT_AUTO_STANDBY_TEXT") == "1" &&
				(request.op == "pending" || request.op == "fetch" || request.op == "acknowledge")) {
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
		exactAuto := os.Getenv("PAWTALK_QUALIFY_EXACT_AUTO_STANDBY_TEXT") == "1"
		wantPackets, wantSubmits := 2, 3
		if exactAuto {
			wantPackets, wantSubmits = 6, 7
		}
		if err != nil || len(stored) != wantPackets || len(handoffs) != wantSubmits || !dropped.Load() {
			t.Errorf("B holds %d ciphertexts after %d submits and one lost response: %v", len(stored), len(handoffs), err)
			return
		}
		if handoffs[0] != handoffs[1] || handoffs[0].status != http.StatusOK || handoffs[2].status != http.StatusOK || handoffs[2] == handoffs[0] {
			t.Error("B must receive an exact message retry and a distinct authenticated device receipt")
		}
		if exactAuto && (handoffs[3].status != http.StatusOK || handoffs[4].status != http.StatusOK ||
			handoffs[5].status != http.StatusOK || handoffs[6].status != http.StatusOK ||
			handoffs[3] == handoffs[0] || handoffs[4] == handoffs[3] ||
			handoffs[5] == handoffs[3] || handoffs[6] == handoffs[5]) {
			t.Error("B follow-ups must have two distinct new messages and authenticated receipts")
		}
		if continued.Load() == 0 {
			t.Error("B inbox never followed its real same-TLS cursor after the filtered page")
		}
		if qualified {
			var signed int
			err := fixture.store.db.QueryRowContext(check, `SELECT count(*) FROM relay_standby_capabilities
				WHERE relay_id=? AND generation_id=? AND feature=?`, scope.RelayID, scope.GenerationID, relayStandbyTextCapability).Scan(&signed)
			if err != nil || signed != 2 {
				t.Errorf("B has %d signed device text proofs: %v", signed, err)
			}
		}
	})
	pin := sha256.Sum256(cert.Certificate[0])
	return map[string]any{"origin": server.URL, "certPem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})),
		"route": map[string]string{"origin": "https://proposed-relay.pawtalk.net", "relayId": scope.RelayID,
			"generationId": scope.GenerationID, "tlsFingerprint": hex.EncodeToString(pin[:])},
		"grants": grants, "expiresAtMs": now.Add(time.Hour).UnixMilli()}
}
