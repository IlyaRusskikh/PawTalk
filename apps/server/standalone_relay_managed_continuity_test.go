//go:build linux || windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A synthetic Host command sequence changes only the Relay generation on one
// protected TLS listener. The media upstream is synthetic; this is not a real
// Host transport or installed-service qualification.
func TestManagedRelayDrainAndReopenKeepsCommunityAndVoice(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	media := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		respond(w, http.StatusOK, map[string]string{"media": "reachable"})
	}))
	defer media.Close()
	target, err := url.Parse(media.URL)
	if err != nil {
		t.Fatal(err)
	}
	community := fixture.runtime.handlerWithVoice(config{}, target)
	lifecycle := newManagedRelayLifecycleHTTP(community)
	server, certificate := newRelayAttachmentHTTPTestServer(t, lifecycle)
	pin := sha256.Sum256(certificate.Certificate[0])
	client := selfhostPinnedClient(certificate.Leaf, hex.EncodeToString(pin[:]))
	defer client.CloseIdleConnections()
	checkCommunity := func() {
		t.Helper()
		var state struct {
			Community struct {
				Name string `json:"name"`
			} `json:"community"`
		}
		selfhostFixtureRequest(t, client, server.URL, http.MethodGet, "/api/v3/state", fixture.member.Token, nil, http.StatusOK, &state)
		if state.Community.Name == "" {
			t.Fatal("Community state disappeared during managed Relay transition")
		}
		selfhostFixtureRequest(t, client, server.URL, http.MethodGet, "/api/v3/voice/move", fixture.member.Token, nil, http.StatusOK, nil)
		selfhostFixtureRequest(t, client, server.URL, http.MethodGet, "/api/v3/voice/move", "", nil, http.StatusUnauthorized, nil)
		var signal struct {
			Media string `json:"media"`
		}
		selfhostFixtureRequest(t, client, server.URL, http.MethodGet, "/rtc/", "", nil, http.StatusOK, &signal)
		if signal.Media != "reachable" {
			t.Fatal("voice proxy disappeared during managed Relay transition")
		}
	}
	checkCommunity()
	selfhostFixtureRequest(t, client, server.URL, http.MethodGet, relayMailboxHTTPPath, "", nil, http.StatusServiceUnavailable, nil)
	var generations, projections atomic.Int32
	releasing, resume := make(chan struct{}), make(chan struct{})
	releaseResume := sync.OnceFunc(func() { close(resume) })
	defer releaseResume()
	owner := func(_ context.Context, _ *membershipStore, _ string) (*relayMailboxHTTPHandler, func(), error) {
		generation := generations.Add(1)
		relay := newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: fixture.gate}, 1).(*relayMailboxHTTPHandler)
		return relay, func() {
			if generation == 1 {
				close(releasing)
				<-resume
			}
		}, nil
	}
	persist := func(context.Context) error { projections.Add(1); return nil }
	if err := lifecycle.openManagedQualified(t.Context(), fixture.runtime, "", owner, 1,
		strings.Repeat("1", 64), strings.Repeat("a", 64), persist); err != nil {
		t.Fatal(err)
	}
	checkCommunity()
	selfhostFixtureRequest(t, client, server.URL, http.MethodGet, relayMailboxHTTPPath, "", nil, http.StatusForbidden, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	drained := make(chan error, 1)
	go func() {
		drained <- lifecycle.drainManaged(ctx, 2, strings.Repeat("2", 64), strings.Repeat("b", 64))
	}()
	select {
	case <-releasing:
	case <-ctx.Done():
		t.Fatal("managed Relay release did not begin")
	}
	checkCommunity()
	selfhostFixtureRequest(t, client, server.URL, http.MethodGet, relayMailboxHTTPPath, "", nil, http.StatusServiceUnavailable, nil)
	releaseResume()
	if err := <-drained; err != nil {
		t.Fatal(err)
	}
	checkCommunity()
	if err := lifecycle.openManagedQualified(t.Context(), fixture.runtime, "", owner, 3,
		strings.Repeat("3", 64), strings.Repeat("c", 64), persist); err != nil {
		t.Fatal(err)
	}
	checkCommunity()
	selfhostFixtureRequest(t, client, server.URL, http.MethodGet, relayMailboxHTTPPath, "", nil, http.StatusForbidden, nil)
	if generations.Load() != 2 || projections.Load() != 2 {
		t.Fatalf("generation/projection counts: %d/%d", generations.Load(), projections.Load())
	}
	if err := lifecycle.drainManaged(t.Context(), 4, strings.Repeat("4", 64), strings.Repeat("d", 64)); err != nil {
		t.Fatal(err)
	}
}
