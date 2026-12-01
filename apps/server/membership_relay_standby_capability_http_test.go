//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayStandbyCapabilitySignedNodeTLS(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is required for the cross-runtime standby capability fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	type endpoint struct {
		Origin, Fingerprint, CertPEM, RelayID, GenerationID, Digest string
		NowMS                                                       int64
		Devices                                                     []map[string]any
	}
	makeEndpoint := func(standby, candidate bool, ids relaypolicy.FriendCodeScope) endpoint {
		t.Helper()
		publisher, terms, _, fixture := newDirectConsentSessionTestFixture(t, ids)
		gate := publisher.gate
		var digest string
		if !candidate {
			offer := testDirectConsentOffer(t, publisher, terms)
			changeTestDirectConsentOffer(t, publisher, fixture, offer, strings.Repeat("d", 64))
			digest = offer.Digest
		}
		if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
			present, err := relayStrictRouteTablePresent(ctx, tx, relayStandbyCapabilityTable)
			if err != nil || present {
				t.Fatal("optional capability schema was already installed", err)
			}
			if standby {
				return ensureRelayStandbyCapabilitySchema(ctx, tx)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		policy := &relayDirectConsentHTTPPolicy{limits: publisher.limits, maxOffers: 2, signalIdentity: true,
			readReceiptCapability: true, standbyCapability: standby}
		if candidate {
			policy.candidate = &relayCandidateConsentPolicy{maxPending: 2, maxPendingPerProfile: 1, maxOffers: 1, ttl: time.Minute}
		}
		handler := newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: gate, authorize: authorizeStoredRelayDirectRoute, directConsent: policy}, 4)
		server, cert := newRelayAttachmentHTTPTestServer(t, handler)
		der := cert.Certificate[0]
		pin := sha256.Sum256(der)
		result := endpoint{Origin: server.URL, Fingerprint: hex.EncodeToString(pin[:]), Digest: digest,
			CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
			RelayID: fixture.scope.RelayID, GenerationID: fixture.scope.GenerationID, NowMS: fixture.now.UnixMilli()}
		addDevice := func(profile, device, head string) {
			t.Helper()
			result.Devices = append(result.Devices, map[string]any{"profileId": profile, "deviceId": device, "rosterHead": head,
				"seed": directConsentTestDeviceKey(t, device).Seed()})
		}
		first, second := terms.route.First, terms.route.Second
		addDevice(first.Device.ProfileID, first.Device.DeviceID, first.RosterHead)
		addDevice(second.Device.ProfileID, second.Device.DeviceID, second.RosterHead)
		for _, participant := range []relayDirectRoutePairParticipant{first, second} {
			if participant.Device.ProfileID == fixture.permission.RecipientID {
				addDevice(participant.Device.ProfileID, fixture.sibling, participant.RosterHead)
			}
		}
		return result
	}
	in, err := json.Marshal(map[string]endpoint{
		"primary": makeEndpoint(true, false, relaypolicy.FriendCodeScope{RelayID: strings.Repeat("1", 64), GenerationID: strings.Repeat("2", 64)}),
		"standby": makeEndpoint(true, true, relaypolicy.FriendCodeScope{RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}),
		"old":     makeEndpoint(false, false, relaypolicy.FriendCodeScope{RelayID: strings.Repeat("5", 64), GenerationID: strings.Repeat("6", 64)}),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(in)
	command := exec.CommandContext(ctx, node, filepath.Join("..", "client", "windows", "tests", "dm-relay-standby-capability-client.cjs"))
	hideWindow(command)
	command.Stdin = bytes.NewReader(in)
	out, err := command.CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte("PASS signed standby capabilities over pinned A and B TLS")) {
		t.Fatalf("standby capability interoperability: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
