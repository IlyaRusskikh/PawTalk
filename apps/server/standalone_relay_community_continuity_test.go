//go:build linux || windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The same protected router, TLS listener, and Community session remain usable
// while the Relay generation releases its resources. The media upstream is a
// synthetic LiveKit endpoint; this checks routing, not live media transport.
func TestProtectedRelayDrainKeepsAuthenticatedCommunityAndVoiceRoutes(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	upstreamCalls := atomic.Int32{}
	media := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		upstreamCalls.Add(1)
		respond(w, http.StatusOK, map[string]string{"media": "reachable"})
	}))
	defer media.Close()
	target, err := url.Parse(media.URL)
	if err != nil {
		t.Fatal(err)
	}
	community := fixture.runtime.handlerWithVoice(config{}, target)
	relay := newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: fixture.gate}, 1).(*relayMailboxHTTPHandler)
	lifecycle := newRelayLifecycleHTTP(community)
	releasing, resume := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	if !lifecycle.installPrepared(protectedStandaloneHTTPHandlerWithCommunity(fixture.runtime, community, relay),
		func() { close(releasing); <-resume }) {
		t.Fatal("shared protected Relay handler was not installed")
	}
	server, certificate := newRelayAttachmentHTTPTestServer(t, lifecycle)
	pin := sha256.Sum256(certificate.Certificate[0])
	client := selfhostPinnedClient(certificate.Leaf, hex.EncodeToString(pin[:]))
	defer client.CloseIdleConnections()
	check := func() {
		t.Helper()
		var state struct {
			Community struct {
				Name string `json:"name"`
			} `json:"community"`
		}
		selfhostFixtureRequest(t, client, server.URL, http.MethodGet, "/api/v3/state", fixture.member.Token, nil, http.StatusOK, &state)
		if state.Community.Name == "" {
			t.Fatal("authenticated Community state lost its name")
		}
		var voice struct {
			ChannelID string `json:"channelId"`
		}
		selfhostFixtureRequest(t, client, server.URL, http.MethodGet, "/api/v3/voice/move", fixture.member.Token, nil, http.StatusOK, &voice)
		selfhostFixtureRequest(t, client, server.URL, http.MethodGet, "/api/v3/voice/move", "", nil, http.StatusUnauthorized, nil)
		var signal struct {
			Media string `json:"media"`
		}
		selfhostFixtureRequest(t, client, server.URL, http.MethodGet, "/rtc/", "", nil, http.StatusOK, &signal)
		if signal.Media != "reachable" {
			t.Fatal("shared LiveKit proxy did not reach the synthetic upstream")
		}
	}
	check()
	selfhostFixtureRequest(t, client, server.URL, http.MethodGet, relayMailboxHTTPPath, "", nil, http.StatusForbidden, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	drained := make(chan error, 1)
	go func() { drained <- lifecycle.drain(ctx) }()
	select {
	case <-releasing:
	case <-ctx.Done():
		t.Fatal("Relay drain did not reach resource release")
	}
	check()
	selfhostFixtureRequest(t, client, server.URL, http.MethodGet, relayMailboxHTTPPath, "", nil, http.StatusNotFound, nil)
	release()
	if err := <-drained; err != nil {
		t.Fatalf("Relay drain: %v", err)
	}
	check()
	selfhostFixtureRequest(t, client, server.URL, http.MethodGet, relayMailboxHTTPPath, "", nil, http.StatusNotFound, nil)
	if upstreamCalls.Load() != 3 {
		t.Fatalf("LiveKit proxy reached upstream %d times, want 3", upstreamCalls.Load())
	}
}
