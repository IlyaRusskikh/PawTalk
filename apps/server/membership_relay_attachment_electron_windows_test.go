package main

import (
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func init() {
	newNativeRelayAttachmentMailbox = func(t *testing.T, gate *relayAuthorityGate) *relayAttachmentMailbox {
		t.Helper()
		const size = 2 * 1024 * 1024
		lease, _ := openManagedAttachmentTestLease(t, t.TempDir(), gate.authority.scope)
		limits := relaypolicy.AttachmentLimits{MaxAttachmentBytes: size, MaxReservedBytes: size, MaxReservations: 1,
			MaxRetainedReservations: 4, MaxSenderReservedBytes: size, MaxSenderReservations: 1, MaxSenderRetained: 4,
			MaxTTL: time.Minute}
		mailbox, err := newRelayAttachmentMailbox(gate, lease, authorizeStoredRelayDirectRoute, limits)
		if err != nil {
			t.Fatal(err)
		}
		return mailbox
	}
}
