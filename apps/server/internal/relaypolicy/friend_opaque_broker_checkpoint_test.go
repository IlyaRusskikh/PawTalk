package relaypolicy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"testing"
)

func TestOpaqueFriendBrokerCheckpointRequiresExactPayloadAndKeepsAckedBytes(t *testing.T) {
	db, now, scope, limits, event := opaquePrototypeFixture(t)
	broker := &publicationTestBroker{}
	verify := func() (uint64, error) {
		t.Helper()
		tx, err := db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		return VerifyOpaqueFriendBrokerCheckpoint(t.Context(), tx, scope, limits,
			func(ctx context.Context, key string) (*BrokerFriendRequest, bool, error) {
				item, err := broker.Lookup(ctx, key)
				return item, false, err
			})
	}
	if count, err := verify(); err != nil || count != 0 {
		t.Fatalf("empty ledger: %d, %v", count, err)
	}
	if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, event); err != nil {
		t.Fatal(err)
	}
	if count, err := verify(); err != nil || count != 0 {
		t.Fatalf("reserved without payload: %d, %v", count, err)
	}
	key, err := OpaqueFriendPrototypeBrokerKey(scope, event.EventID)
	if err != nil || broker.PutIfAbsent(t.Context(), key, event.Ciphertext, event.ExpiresAt) != nil {
		t.Fatal(err)
	}
	if _, err := verify(); !errors.Is(err, ErrOpaqueFriendJournal) {
		t.Fatalf("ambiguous publish accepted: %v", err)
	}
	if sequence, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope,
		opaqueFixedClock(now), event.EventID, event.Ciphertext); err != nil || sequence != 41 {
		t.Fatalf("publish: %d, %v", sequence, err)
	}
	if count, err := verify(); err != nil || count != 1 {
		t.Fatalf("published payload: %d, %v", count, err)
	}
	if _, err := db.ExecContext(t.Context(), `UPDATE main.relay_friend_opaque_events SET acknowledged=1
		WHERE relay_id=? AND generation_id=? AND event_id=?`, scope.RelayID, scope.GenerationID, event.EventID); err != nil {
		t.Fatal(err)
	}
	if count, err := verify(); err != nil || count != 1 {
		t.Fatalf("transport ACK lost physical accounting: %d, %v", count, err)
	}
	broker.stored.CiphertextDigest = sha256.Sum256([]byte("wrong ciphertext"))
	if _, err := verify(); !errors.Is(err, ErrOpaqueFriendJournal) {
		t.Fatalf("different broker bytes accepted: %v", err)
	}
	broker.stored = nil
	if _, err := verify(); !errors.Is(err, ErrOpaqueFriendJournal) {
		t.Fatalf("missing broker bytes accepted: %v", err)
	}
}
