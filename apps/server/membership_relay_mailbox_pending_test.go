package main

import (
	"errors"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayInboxCursorBindingAndExpiry(t *testing.T) {
	var cursors relayInboxCursors[relaypolicy.DeviceEnvelopeKey]
	scope := relayInboxScope([32]byte{1}, "credential")
	key := relaypolicy.DeviceEnvelopeKey{SenderID: "sender", SenderDeviceID: "sender-device", EnvelopeID: "envelope"}
	token, err := cursors.issue(scope, key)
	if err != nil || !validHexID(token, 64) {
		t.Fatal("cursor was not issued")
	}
	for _, foreign := range []relayInboxCursorScope{
		relayInboxScope([32]byte{2}, "credential"), relayInboxScope([32]byte{1}, "other"),
	} {
		if _, err := cursors.resolve(&token, foreign); !errors.Is(err, errRelaySessionDenied) {
			t.Fatal("cursor crossed its TLS or credential scope")
		}
	}
	if got, err := cursors.resolve(&token, scope); err != nil || got != key {
		t.Fatal("valid cursor did not resolve")
	}
	var friendCursors relayInboxCursors[relaypolicy.FriendRequestInboxKey]
	if _, err := friendCursors.resolve(&token, scope); !errors.Is(err, errRelaySessionDenied) {
		t.Fatal("direct mailbox cursor resolved in the Friends request queue")
	}
	repeated, err := cursors.issue(scope, key)
	if err != nil || repeated != token {
		t.Fatal("exact retry did not reuse cursor")
	}
	entry := cursors.entries[token]
	entry.until = time.Now().Add(-time.Second)
	cursors.entries[token] = entry
	if _, err := cursors.resolve(&token, scope); !errors.Is(err, errRelaySessionDenied) {
		t.Fatal("expired cursor resolved")
	}
}
