//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestStandaloneRelayCapabilitiesBeforeCredentials(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	gate := fixture.gate
	var hostQueries atomic.Int64
	gate.observe = func(context.Context, relayHostObservationRequest) (relayHostObservationResponse, error) {
		hostQueries.Add(1)
		return relayHostObservationResponse{}, errRelayHostObservationDenied
	}
	mailbox := relayDeviceMailbox{gate: gate, broker: &relayDeviceMailboxTestBroker{}, maxTTL: time.Minute,
		limits:          relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 32, MaxReservedBytes: 64, MaxReservations: 4},
		rosterPublisher: &relayRosterPublisher{gate: gate, policy: relayRosterPublicationPolicy{maxWindow: time.Minute, maxStoredProfiles: 4}},
		authorize: func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, relaypolicy.DeviceEnvelopeAddress, time.Time) (relayDirectRouteWindow, error) {
			return relayDirectRouteWindow{}, errRelayDirectRouteDenied
		},
	}
	full := mailbox
	full.directConsent = &relayDirectConsentHTTPPolicy{
		limits:    relayDirectConsentLimits{maxPairs: 4, challengeTTL: 5 * time.Second, maxLease: time.Minute, policy: strings.Repeat("d", 64)},
		maxOffers: 2, sibling: &relaySiblingConsentHTTPPolicy{maxCollections: 2, collectionTTL: 10 * time.Second},
		candidate:      &relayCandidateConsentPolicy{maxPending: 2, maxPendingPerProfile: 1, maxOffers: 1, ttl: time.Minute},
		signalIdentity: true, consentPreKey: true, consentReceipt: true,
	}
	full.signalPreKeys = &relaySignalPreKeyPolicy{maxTotal: 4, maxPerDevice: 2}
	wire := func(mailbox relayDeviceMailbox) http.Handler {
		return protectedStandaloneHTTPHandler(fixture.runtime, config{}, nil,
			newRelayMailboxHTTPHandler(mailbox, 2).(*relayMailboxHTTPHandler))
	}
	server, serverCert := newRelayAttachmentHTTPTestServer(t, wire(full))
	limited, limitedCert := newRelayAttachmentHTTPTestServer(t, wire(mailbox))
	legacy, legacyCert := newRelayAttachmentHTTPTestServer(t, protectedStandaloneHTTPHandler(fixture.runtime, config{}, nil, nil))
	plain := httptest.NewServer(wire(full))
	t.Cleanup(plain.Close)
	client := func(t *testing.T, endpoint *httptest.Server, method, uri string, headers http.Header, body string, status int) *http.Response {
		t.Helper()
		var request *http.Request
		var err error
		if body != "" {
			request, err = http.NewRequestWithContext(t.Context(), method, endpoint.URL+uri, strings.NewReader(body))
		} else {
			request, err = http.NewRequestWithContext(t.Context(), method, endpoint.URL+uri, nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		request.Header = headers
		noRedirect := *endpoint.Client()
		noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		response, err := noRedirect.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = response.Body.Close() })
		if response.StatusCode != status {
			t.Fatalf("%s %s got %d, want %d", method, uri, response.StatusCode, status)
		}
		return response
	}
	for _, target := range []struct {
		name      string
		endpoint  *httptest.Server
		features  []string
		candidate string
	}{
		{"qualified", server, []string{"mailbox", "direct-consent-issue", "consent-signal-identity", "consent-prekey", "consent-receipt"}, "1"},
		{"mailbox only", limited, []string{"mailbox"}, ""},
	} {
		t.Run(target.name, func(t *testing.T) {
			response := client(t, target.endpoint, http.MethodGet, relayCapabilityPath, nil, "", http.StatusOK)
			var reply relayCapabilityReply
			decoder := json.NewDecoder(response.Body)
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&reply); err != nil || reply.Version != 1 || reply.RelayID != fixture.scope.RelayID ||
				reply.GenerationID != fixture.scope.GenerationID || !slices.Equal(reply.Features, target.features) ||
				response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Set-Cookie") != "" ||
				response.Header.Get(relayCandidateConsentHeader) != target.candidate {
				t.Fatalf("unexpected protocol offer: %+v %v", reply, err)
			}
		})
	}
	for _, protectedHeader := range []string{"Authorization", "Proxy-Authorization", "Cookie", "Origin", "Forwarded"} {
		client(t, server, http.MethodGet, relayCapabilityPath, http.Header{protectedHeader: {"fixture"}}, "", http.StatusForbidden)
	}
	client(t, server, http.MethodGet, relayCapabilityPath, nil, "fixture", http.StatusForbidden)
	client(t, server, http.MethodPost, relayCapabilityPath, nil, "", http.StatusMethodNotAllowed)
	client(t, server, http.MethodGet, relayCapabilityPath+"?redirect=1", nil, "", http.StatusNotFound)
	client(t, server, http.MethodGet, relayCapabilityPath+"/", nil, "", http.StatusNotFound)
	client(t, server, http.MethodGet, "/api/dm/v1/%63apabilities", nil, "", http.StatusNotFound)
	client(t, legacy, http.MethodGet, relayCapabilityPath, nil, "", http.StatusNotFound)
	client(t, plain, http.MethodGet, relayCapabilityPath, nil, "", http.StatusForbidden)
	t.Run("trusted client", func(t *testing.T) {
		node, err := exec.LookPath("node")
		if err != nil {
			t.Skip("Node is required for the pinned Friends compatibility probe")
		}
		for _, target := range []struct {
			base  string
			leaf  []byte
			match bool
		}{
			{server.URL, serverCert.Certificate[0], true},
			{limited.URL, limitedCert.Certificate[0], false},
			{legacy.URL, legacyCert.Certificate[0], false},
		} {
			fingerprint := sha256.Sum256(target.leaf)
			input, err := json.Marshal(map[string]any{
				"base": target.base, "compatible": target.match, "candidateConsent": target.match,
				"route": map[string]string{
					"origin": "https://relay.pawtalk.net", "tlsFingerprint": hex.EncodeToString(fingerprint[:]),
					"relayId": fixture.scope.RelayID, "generationId": fixture.scope.GenerationID,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			command := exec.CommandContext(ctx, node, filepath.Join("..", "client", "windows", "tests", "friends-relay-capabilities-https.cjs"))
			hideWindow(command)
			command.Stdin = bytes.NewReader(input)
			output, err := command.CombinedOutput()
			cancel()
			marker := "PASS Friends Relay precredential capability unavailable"
			if target.match {
				marker = "PASS Friends Relay precredential capability compatible"
			}
			if err != nil || strings.TrimSpace(string(output)) != marker {
				t.Fatalf("pinned client probe: %v\n%s", err, output)
			}
		}
	})
	if got := hostQueries.Load(); got != 0 {
		t.Fatalf("credentialless compatibility queried Host %d times", got)
	}
}
