package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestFriendDecisionV7HistoricalLocatorNeedsCurrentRosterGrantAndSignalIdentity(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	root := ed25519.NewKeyFromSeed(bytesRepeated(0x41, 32))
	holder := ed25519.NewKeyFromSeed(bytesRepeated(0x42, 32))
	rosterProof := signTestRelayRoster(t, root, holder, verifiedRelayRoster{}, fixture.now)
	roster := verifiedTestRelayRoster(t, rosterProof)
	observeTestRelayRoster(t, fixture, roster.profileID, rosterProof, relayRosterAccepted, nil)
	grantID := strings.Repeat("d", 64)
	issueRelayRosterTestGrant(t, fixture, grantID, roster.profileID)
	device := rosterProof.Record.Devices[0]
	historical := friendEventFenceHolder{DeviceID: device.DeviceID, DeviceKey: device.DeviceKey}
	tx := fixture.tx(t)
	defer tx.Rollback()
	if _, _, _, err := currentFriendDecisionV7HolderIdentity(t.Context(), tx, fixture.scope,
		historical, roster.profileID, fixture.now); err == nil {
		t.Fatal("historical root key alone opened a current Signal route")
	}
	publicKey := make([]byte, 33)
	publicKey[0] = 0x05
	for index := 1; index < len(publicKey); index++ {
		publicKey[index] = byte(index)
	}
	identity := relaySignalIdentityProof{Version: 1, ProfileID: roster.profileID,
		DeviceID: historical.DeviceID, RosterHead: roster.head,
		SignalPublicKey: base64.RawURLEncoding.EncodeToString(publicKey)}
	frame, err := signatureFrame(relaySignalIdentityDomain, "1", identity.ProfileID,
		identity.DeviceID, identity.RosterHead, identity.SignalPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	identity.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(holder, frame))
	if _, err := tx.ExecContext(t.Context(), `INSERT INTO relay_signal_identities
		(relay_id,generation_id,profile_id,device_id,roster_head,signal_public_key,signature)
		VALUES(?,?,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID,
		identity.ProfileID, identity.DeviceID, identity.RosterHead,
		identity.SignalPublicKey, identity.Signature); err != nil {
		t.Fatal(err)
	}
	got, grant, until, err := currentFriendDecisionV7HolderIdentity(t.Context(), tx, fixture.scope,
		historical, roster.profileID, fixture.now)
	if err != nil || got != identity || grant != grantID || until <= fixture.now.UnixMilli() {
		t.Fatalf("current route proof = %+v, %q, %d, %v", got, grant, until, err)
	}
	historical.DeviceKey = strings.Repeat("A", 43)
	if _, _, _, err := currentFriendDecisionV7HolderIdentity(t.Context(), tx, fixture.scope,
		historical, roster.profileID, fixture.now); err == nil {
		t.Fatal("changed historical device key opened a current route")
	}
	if _, _, _, err := currentFriendDecisionV7HolderIdentity(t.Context(), tx, fixture.scope,
		friendEventFenceHolder{DeviceID: device.DeviceID, DeviceKey: device.DeviceKey},
		roster.profileID, fixture.now.Add(2*time.Hour)); err == nil {
		t.Fatal("expired roster and grant opened a route")
	}
}
