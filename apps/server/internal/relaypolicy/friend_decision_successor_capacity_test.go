package relaypolicy

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"
)

// F6 handoffs retain every bearer tombstone. A low Host per-request budget
// must stop further handoffs instead of reclaiming an old slot and permitting
// reuse. A fully provisioned 17-holder route needs at least two directions
// per holder (34 retained capability slots) before page/receipt quota sizing.
func TestFriendDecisionLongHandoffCapacityFailsClosedWithoutSlotReuse(t *testing.T) {
	db, now, scope, limits, original := opaquePrototypeFixture(t)
	limits.MaxCapabilities = 34
	limits.MaxCapabilitiesPerRequest = 4
	issue := func(index int, at time.Time) error {
		capability := OpaqueFriendCapability{RequestID: original.RequestID,
			SenderID: original.SenderID, SenderDeviceID: original.SenderDeviceID,
			SenderGrantID: original.SenderGrantID, RecipientID: original.RecipientID,
			RecipientDeviceID: fmt.Sprintf("%064x", index+1), RecipientGrantID: "recipient-grant",
			SecretDigest: sha256.Sum256([]byte(fmt.Sprintf("successor-capability-%d", index))),
			ExpiresAt:    at.Add(15 * time.Minute)}
		return grantTxn(t.Context(), db, func(tx *sql.Tx) error {
			return RecordOpaqueFriendPrototypeCapability(t.Context(), tx, scope, at, limits, capability)
		})
	}
	for i := 0; i < 3; i++ {
		if err := issue(i, now); err != nil {
			t.Fatalf("slot %d: %v", i, err)
		}
	}
	if err := issue(3, now); !errors.Is(err, ErrOpaqueFriendCapacity) {
		t.Fatalf("fifth retained capability bypassed low Host budget: %v", err)
	}
	if err := issue(3, now.Add(31*time.Minute)); !errors.Is(err, ErrOpaqueFriendCapacity) {
		t.Fatalf("expired bearer tombstone restored a slot: %v", err)
	}
	limits.MaxCapabilitiesPerRequest = 34
	for i := 3; i < 33; i++ {
		if err := issue(i, now); err != nil {
			t.Fatalf("qualified slot %d: %v", i, err)
		}
	}
	if err := issue(33, now); !errors.Is(err, ErrOpaqueFriendCapacity) {
		t.Fatalf("35th retained capability bypassed full bound: %v", err)
	}
}
