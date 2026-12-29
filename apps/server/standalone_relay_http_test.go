package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestProtectedStandaloneRelaySharesRoomWriterAndKeepsCommunityRoutes(t *testing.T) {
	ctx := context.Background()
	store := testMembershipStore(t)
	certificate, fingerprint, err := roomCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := newTestMemberSigner(1)
	owner := protectedSelfhostOwner{
		ProfileKey:   hex.EncodeToString(keys.root.Public().(ed25519.PublicKey)),
		DeviceKey:    hex.EncodeToString(keys.device.Public().(ed25519.PublicKey)),
		AgreementKey: testRecipientKey(t, 13),
		Nickname:     "Standalone route owner",
		DeviceLabel:  "Local test",
	}
	pending, err := prepareProtectedSelfhost(ctx, store, fingerprint, owner)
	if err != nil {
		t.Fatal(err)
	}
	approved := signProtectedSelfhostFixture(t, pending.offer, fingerprint, owner.AgreementKey, keys)
	runtime, _, err := pending.activate(ctx, store, approved)
	if err != nil {
		t.Fatal(err)
	}
	target, err := url.Parse("http://127.0.0.1:18446")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config{APIKey: "test", APISecret: strings.Repeat("e", 64), PresenceURL: target.String()}
	otherStore := testMembershipStore(t)
	splitFence := &membershipStore{db: runtime.store.db}
	tests := []struct {
		name            string
		inject          bool
		lifecycle       bool
		authorityStore  *membershipStore
		sessionStore    *membershipStore
		wantMailboxCode int
	}{
		{name: "normal startup", wantMailboxCode: http.StatusNotFound},
		{name: "same writer and fence", inject: true, authorityStore: store, sessionStore: store, wantMailboxCode: http.StatusForbidden},
		{name: "lifecycle same writer and fence", inject: true, lifecycle: true, authorityStore: store, sessionStore: store, wantMailboxCode: http.StatusForbidden},
		{name: "foreign authority database", inject: true, authorityStore: otherStore, sessionStore: store, wantMailboxCode: http.StatusNotFound},
		{name: "foreign session writer", inject: true, authorityStore: store, sessionStore: otherStore, wantMailboxCode: http.StatusNotFound},
		{name: "split authority fence", inject: true, authorityStore: store, sessionStore: splitFence, wantMailboxCode: http.StatusNotFound},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var relay *relayMailboxHTTPHandler
			if test.inject {
				relay = newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: &relayAuthorityGate{
					authority: relayAuthorityDatabase{db: test.authorityStore.db},
					runtime:   &relaySessionRuntime{store: test.sessionStore},
				}}, 1).(*relayMailboxHTTPHandler)
			}
			var handler http.Handler = protectedStandaloneHTTPHandler(runtime, cfg, target, relay)
			if test.lifecycle {
				community := runtime.handlerWithVoice(cfg, target)
				live := newRelayLifecycleHTTP(community)
				if !live.installPrepared(protectedStandaloneHTTPHandlerWithCommunity(runtime, community, relay), func() {}) {
					t.Fatal("qualified fixture Relay was not installed")
				}
				t.Cleanup(func() { _ = live.drain(context.Background()) })
				handler = live
			}
			settings := standaloneHTTPServer(handler, certificate)
			server := httptest.NewUnstartedServer(handler)
			server.TLS = settings.TLSConfig
			server.StartTLS()
			defer server.Close()
			client := selfhostPinnedClient(certificate.Leaf, fingerprint)
			defer client.CloseIdleConnections()
			request := func(path string, status int, output any) {
				t.Helper()
				selfhostFixtureRequest(t, client, server.URL, http.MethodGet, path, "", nil, status, output)
			}
			var health struct {
				Status   string `json:"status"`
				Protocol int    `json:"apiProtocolVersion"`
			}
			request("/healthz", http.StatusOK, &health)
			var account protectedRuntimeConfig
			request("/api/config", http.StatusOK, &account)
			if health.Status != "ok" || health.Protocol != 3 || account.Protocol != 3 || !account.Voice {
				t.Fatalf("Community config or health changed: health=%+v config=%+v", health, account)
			}
			// GET reaches the exact Relay route only with the matching writer.
			request(relayMailboxHTTPPath, test.wantMailboxCode, nil)
			request(relayTypingHTTPPath, http.StatusNotFound, nil)
			request(relayMailboxHTTPPath+"?extra=value", http.StatusNotFound, nil)
			request("/api/dm/v1/%6Dailbox", http.StatusNotFound, nil)
		})
	}
}
