//go:build linux || windows

package main

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// The signed session is real, while the Host observer is the existing local
// test authority. This checks the on-wire feature advertisement, not Host
// recovery or an end-to-end withdrawal transcript.
func TestOpaqueFriendCapabilityAnnouncedOnlyAfterQualifiedFinish(t *testing.T) {
	ctx := t.Context()
	scope, budget := testEmbeddedRelayBrokerConfig(t, "b")
	broker, err := openEmbeddedRelayBroker(ctx, t.TempDir(), scope, budget, 128, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(broker.Close)
	publisher, terms, host, fixture := newDirectConsentSessionTestFixture(t, scope)
	capacity := relayCapacitySnapshot{relayID: scope.RelayID, generation: scope.GenerationID,
		maxQueuedBytes: 64 << 10, messageTTL: 2 * time.Hour}
	limits := relaypolicy.OpaqueFriendLimits{MaxCapabilities: 2, MaxRetainedEvents: 4,
		MaxEventsPerCapability: 2, MaxEnvelopeBytes: 4096, MaxReservedBytes: 16 << 10,
		MaxLifetime: time.Hour}
	mailbox := relayDeviceMailbox{gate: publisher.gate, broker: broker,
		friendRequests:    &relayFriendRequestPolicy{maxTTL: time.Minute},
		signalPreKeys:     &relaySignalPreKeyPolicy{maxTotal: 8, maxPerDevice: 4},
		qualifiedCapacity: &capacity, opaqueFriendLimits: &limits}
	device := terms.pair().first
	base := &managedAttachmentTestFixture{relaySessionTestFixture: fixture.relaySessionTestFixture}
	open := func() (*relayAttachmentHTTPTestPeer, http.Header) {
		t.Helper()
		peer := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))(ctx)
		headers := signInRelayAttachmentHTTPTestPeer(t, ctx, peer, base, device.ProfileID, device.DeviceID,
			relayDirectSend, directConsentTestDeviceKey(t, device.DeviceID), "")
		return peer, headers
	}
	old, oldHeaders := open()
	defer old.connection.Close()
	if oldHeaders.Get("PawTalk-Preaccept-Events") != "" {
		t.Fatal("protocol 3 announced preaccept before Host migration")
	}

	previous := host.confirmed
	tx := fixture.tx(t)
	planned, err := publisher.gate.authority.planRelayPreacceptMigration(ctx, tx, previous, strings.Repeat("d", 64))
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := publisher.gate.authority.commitPreparedRelayPreacceptMigration(ctx, previous, planned); err != nil {
		t.Fatal(err)
	}
	// The fake Host confirms the exact successor; the real migration and its
	// independently retained Host record are qualified elsewhere.
	host.confirmed = planned
	publisher.gate.authority.protocol = 4
	qualified, headers := open()
	defer qualified.connection.Close()
	if headers.Get(relayMailboxStorageHeader) != "persistent" ||
		headers.Get("PawTalk-Preaccept-Events") != "1" {
		t.Fatalf("qualified authenticated finish headers = %v", headers)
	}
	// An invalidated Host observation must deny even the begin handshake; it
	// cannot emit a stale feature announcement on a new session.
	host.confirmed.Digest = strings.Repeat("e", 64)
	roster, err := loadRelayRoster(ctx, fixture.store.db, scope, device.ProfileID)
	if err != nil {
		t.Fatal(err)
	}
	denied := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))(ctx)
	defer denied.connection.Close()
	readRelayAttachmentHTTPTestResponse(t, denied.post(t, ctx, map[string]any{
		"op": "begin", "profileId": device.ProfileID, "deviceId": device.DeviceID,
		"rosterHead": roster.head, "scopes": relayDirectSend,
	}), http.StatusForbidden, nil)
}
