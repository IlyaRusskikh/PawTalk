//go:build windows

package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestWindowsRelayCapacitySignedSnapshotsAdvanceAndWake(t *testing.T) {
	session, err := newWindowsRelayCommunityAuthoritySession(strings.Repeat("e", 64),
		windowsRelayWorkerBinding{Project: "pawtalk-123456789abc", RelayID: strings.Repeat("a", 64),
			Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("d", 32)}, "",
		func(context.Context, []byte, func() bool) ([]byte, error) {
			return nil, errWindowsRelayCommunityAuthority
		})
	if err != nil {
		t.Fatal(err)
	}
	defer session.clear()
	if _, err := session.handle(t.Context(), []byte(`{"operation":"bootstrap","runtimeInstanceID":"`+session.runtimeID+`"}`),
		func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	for i := uint64(1); i <= 8; i++ {
		session.mu.Lock()
		changed := session.capacityChanged
		session.mu.Unlock()
		done := make(chan *windowsRelayCapacitySignedSnapshot, 1)
		go func() {
			<-changed
			done <- session.capacitySnapshot.Load()
		}()
		testWindowsRelaySchemaObservation(t, session, "ABSENT")
		select {
		case snapshot := <-done:
			if snapshot == nil || snapshot.sequence != i || snapshot.f.state != "ABSENT" || snapshot.seenAt.IsZero() {
				t.Fatal("snapshot sequence or signed state changed")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("signed observation did not wake resident")
		}
	}
	session.clear()
	if session.capacitySnapshot.Load() != nil {
		t.Fatal("closed session retained signed observation")
	}
}
