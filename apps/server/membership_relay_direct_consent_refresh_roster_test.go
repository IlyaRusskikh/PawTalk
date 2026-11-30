package main

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRelayConsentRefreshRetainsExactDeviceAcrossSignedRosters(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	root, writer := newTestMemberSigner(20).root, fixture.key
	deviceKey, nextWriter := newTestMemberSigner(21).device, newTestMemberSigner(22).device
	initial := signTestRelayRoster(t, root, writer, verifiedRelayRoster{}, fixture.now, deviceKey)
	first := verifiedTestRelayRoster(t, initial)
	observeTestRelayRoster(t, fixture, first.profileID, initial, relayRosterAccepted, nil)

	fixture.now = fixture.now.Add(11 * time.Minute)
	transferred := signTestRelayRoster(t, root, nextWriter, first, fixture.now, deviceKey)
	second := verifiedTestRelayRoster(t, transferred)
	observeTestRelayRoster(t, fixture, second.profileID, transferred, relayRosterAccepted, nil)

	fixture.now = fixture.now.Add(time.Minute)
	last := signTestRelayRoster(t, root, nextWriter, second, fixture.now, deviceKey)
	current := verifiedTestRelayRoster(t, last)
	observeTestRelayRoster(t, fixture, current.profileID, last, relayRosterAccepted, nil)

	device := relayDirectRoutePairDevice{first.profileID, publicKeyID(deviceKey.Public().(ed25519.PublicKey))}
	for _, test := range []struct {
		name               string
		previousHead, head string
		deviceID           string
		mutation           string
		elapsed            time.Duration
		want               error
	}{
		{name: "unchanged head", previousHead: current.head, head: current.head},
		{name: "expired ancestor through writer transfer", previousHead: first.head, head: current.head},
		{name: "wrong ancestor", previousHead: strings.Repeat("a", 64), head: current.head, want: errRelayDirectRouteDenied},
		{name: "stale terminal", previousHead: first.head, head: second.head, want: errRelayDirectRouteDenied},
		{name: "old writer is an absent device", previousHead: first.head, head: current.head,
			deviceID: initial.Approval.WriterDevice, want: errRelayDirectRouteDenied},
		{name: "expired terminal", previousHead: first.head, head: current.head, elapsed: 10 * time.Minute, want: errRelayDirectRouteDenied},
		{name: "missing intermediate", previousHead: first.head, head: current.head,
			mutation: "DELETE FROM relay_session_roster_history WHERE revision=2", want: errRelayDirectRouteDenied},
		{name: "truncated ancestor", previousHead: first.head, head: current.head,
			mutation: "DELETE FROM relay_session_roster_history WHERE revision=1", want: errRelayDirectRouteDenied},
		{name: "missing archive schema", previousHead: first.head, head: current.head,
			mutation: "DROP TABLE relay_session_roster_history", want: errRelayDirectRouteDenied},
		{name: "invalid stored proof", previousHead: first.head, head: current.head,
			mutation: "UPDATE relay_session_roster_history SET proof='{}' WHERE revision=2", want: errRelayDirectRouteDenied},
		{name: "quarantined terminal", previousHead: first.head, head: current.head,
			mutation: "UPDATE relay_session_rosters SET quarantined=1", want: errRelayDirectRouteDenied},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx := fixture.tx(t)
			defer tx.Rollback()
			if test.mutation != "" {
				if _, err := tx.ExecContext(t.Context(), test.mutation); err != nil {
					t.Fatal(err)
				}
			}
			observed := device
			if test.deviceID != "" {
				observed.DeviceID = test.deviceID
			}
			err := verifyRelayRetainedDevice(t.Context(), tx, fixture.scope, fixture.now.Add(test.elapsed),
				observed, test.previousHead, test.head)
			if !errors.Is(err, test.want) {
				t.Fatalf("retained device proof = %v, want %v", err, test.want)
			}
		})
	}
}

func TestRelayConsentRefreshRejectsRemovedAndReaddedDevice(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	root, writer := newTestMemberSigner(20).root, fixture.key
	deviceKey := newTestMemberSigner(21).device
	initial := signTestRelayRoster(t, root, writer, verifiedRelayRoster{}, fixture.now, deviceKey)
	first := verifiedTestRelayRoster(t, initial)
	observeTestRelayRoster(t, fixture, first.profileID, initial, relayRosterAccepted, nil)

	without := signTestRelayRoster(t, root, writer, first, fixture.now)
	second := verifiedTestRelayRoster(t, without)
	observeTestRelayRoster(t, fixture, second.profileID, without, relayRosterAccepted, nil)

	restored := signTestRelayRoster(t, root, writer, second, fixture.now, deviceKey)
	current := verifiedTestRelayRoster(t, restored)
	observeTestRelayRoster(t, fixture, current.profileID, restored, relayRosterAccepted, nil)

	tx := fixture.tx(t)
	defer tx.Rollback()
	device := relayDirectRoutePairDevice{first.profileID, publicKeyID(deviceKey.Public().(ed25519.PublicKey))}
	err := verifyRelayRetainedDevice(t.Context(), tx, fixture.scope, fixture.now, device, first.head, current.head)
	if !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("removed device continuity = %v, want denial", err)
	}
}
