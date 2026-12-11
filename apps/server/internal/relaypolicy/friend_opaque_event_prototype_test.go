package relaypolicy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

func opaquePrototypeFixture(t *testing.T) (*sql.DB, time.Time, FriendCodeScope, OpaqueFriendLimits, OpaqueFriendEnvelope) {
	t.Helper()
	db, now := newGrantTestDB(t), grantTime()
	scope := FriendCodeScope{RelayID: "relay-opaque", GenerationID: "generation-opaque"}
	limits := OpaqueFriendLimits{MaxCapabilities: 2, MaxRetainedEvents: 2,
		MaxEventsPerCapability: 2, MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxLifetime: time.Hour}
	var installed int
	if err := db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM sqlite_master WHERE name='relay_friend_opaque_events'`).Scan(&installed); err != nil || installed != 0 {
		t.Fatalf("prototype must be absent from production schema: count=%d err=%v", installed, err)
	}
	for _, basis := range [][2]string{{"sender", "sender-grant"}, {"recipient", "recipient-grant"}} {
		addFriendCodeGrant(t, db, now, basis[1], basis[0])
	}
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		return InstallOpaqueFriendPrototypeSchema(t.Context(), tx)
	}); err != nil {
		t.Fatal(err)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	bearer := base64.RawURLEncoding.EncodeToString(secret)
	cap := OpaqueFriendCapability{SenderID: "sender", SenderDeviceID: opaqueDevice('a'), SenderGrantID: "sender-grant",
		RecipientID: "recipient", RecipientDeviceID: opaqueDevice('b'), RecipientGrantID: "recipient-grant",
		SecretDigest: sha256.Sum256(secret), ExpiresAt: now.Add(30 * time.Minute)}
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		return RecordOpaqueFriendPrototypeCapability(t.Context(), tx, scope, now, limits, cap)
	}); err != nil {
		t.Fatal(err)
	}
	env := OpaqueFriendEnvelope{SenderID: cap.SenderID, SenderDeviceID: cap.SenderDeviceID,
		SenderGrantID: cap.SenderGrantID, RecipientID: cap.RecipientID, RecipientDeviceID: cap.RecipientDeviceID,
		EventID: "opaque-event-1", Capability: bearer, ExpiresAt: now.Add(20 * time.Minute),
		Ciphertext: []byte("opaque Signal packet one")}
	return db, now, scope, limits, env
}

func opaqueDevice(c byte) string {
	data := make([]byte, 64)
	for i := range data {
		data[i] = c
	}
	return string(data)
}

func reserveOpaqueFixture(t *testing.T, db *sql.DB, scope FriendCodeScope, now time.Time,
	limits OpaqueFriendLimits, env OpaqueFriendEnvelope) (OpaqueFriendRecord, bool, error) {
	t.Helper()
	var row OpaqueFriendRecord
	var duplicate bool
	err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		var err error
		row, duplicate, err = ReserveOpaqueFriendPrototypeEvent(t.Context(), tx, scope, now, limits, env)
		return err
	})
	return row, duplicate, err
}

func TestOpaqueFriendPrototypeExactRetryCapacityAndLegacyIsolation(t *testing.T) {
	db, now, scope, limits, env := opaquePrototypeFixture(t)
	row, duplicate, err := reserveOpaqueFixture(t, db, scope, now, limits, env)
	if err != nil || duplicate || row.EventID != env.EventID {
		t.Fatalf("reserve: duplicate=%v err=%v", duplicate, err)
	}
	_, duplicate, err = reserveOpaqueFixture(t, db, scope, now, limits, env)
	if err != nil || !duplicate {
		t.Fatalf("exact retry: duplicate=%v err=%v", duplicate, err)
	}
	changed := env
	changed.Ciphertext = []byte("different opaque bytes")
	if _, _, err = reserveOpaqueFixture(t, db, scope, now, limits, changed); !errors.Is(err, ErrOpaqueFriendConflict) {
		t.Fatalf("changed retry=%v", err)
	}
	broker := &publicationTestBroker{putError: errors.New("lost broker acknowledgement")}
	seq, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope, now, env.EventID, env.Ciphertext)
	if err != nil || seq != 41 || broker.puts != 1 {
		t.Fatalf("ambiguous publish: seq=%d puts=%d err=%v", seq, broker.puts, err)
	}
	var databaseSeq int
	var databaseName, databasePath string
	if err := db.QueryRowContext(t.Context(), `PRAGMA database_list`).Scan(&databaseSeq, &databaseName, &databasePath); err != nil || databasePath == "" {
		t.Fatalf("database path: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = openGrantTestDB(t, databasePath)
	seq, err = PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope, now, env.EventID, env.Ciphertext)
	if err != nil || seq != 41 || broker.puts != 1 {
		t.Fatalf("restart retry: seq=%d puts=%d err=%v", seq, broker.puts, err)
	}
	if _, err = PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope, now, env.EventID, changed.Ciphertext); !errors.Is(err, ErrOpaqueFriendConflict) {
		t.Fatalf("changed publication=%v", err)
	}
	if err = grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		items, _, err := ListPublishedFriendRequestsForDevice(t.Context(), tx, scope, now,
			env.RecipientID, env.RecipientDeviceID, "recipient-grant", FriendRequestInboxKey{})
		if err != nil {
			return err
		}
		if len(items) != 0 {
			t.Fatalf("v2 leaked into legacy inbox: %d", len(items))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	env.EventID, env.Ciphertext = "opaque-event-2", []byte("opaque Signal packet two")
	if _, _, err = reserveOpaqueFixture(t, db, scope, now, limits, env); err != nil {
		t.Fatal(err)
	}
	env.EventID = "opaque-event-3"
	if _, _, err = reserveOpaqueFixture(t, db, scope, now, limits, env); !errors.Is(err, ErrOpaqueFriendCapacity) {
		t.Fatalf("retained limit=%v", err)
	}
}

func TestOpaqueFriendPrototypeRejectsWrongScopeRevocationAndExpiry(t *testing.T) {
	db, now, scope, limits, env := opaquePrototypeFixture(t)
	for name, mutate := range map[string]func(*OpaqueFriendEnvelope){
		"bearer":   func(e *OpaqueFriendEnvelope) { e.Capability = "not-a-bearer" },
		"device":   func(e *OpaqueFriendEnvelope) { e.RecipientDeviceID = opaqueDevice('c') },
		"pair":     func(e *OpaqueFriendEnvelope) { e.RecipientID = "other" },
		"grant":    func(e *OpaqueFriendEnvelope) { e.SenderGrantID = "other-grant" },
		"lifetime": func(e *OpaqueFriendEnvelope) { e.ExpiresAt = now.Add(31 * time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := env
			mutate(&changed)
			if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, changed); !errors.Is(err, ErrOpaqueFriendDenied) {
				t.Fatalf("wanted denial, got %v", err)
			}
		})
	}
	otherScope := scope
	otherScope.GenerationID = "other-generation"
	if _, _, err := reserveOpaqueFixture(t, db, otherScope, now, limits, env); !errors.Is(err, ErrOpaqueFriendDenied) {
		t.Fatalf("cross-generation=%v", err)
	}
	if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, env); err != nil {
		t.Fatal(err)
	}
	revokeTestGrant(t, db, now.Add(time.Second), Revocation{GrantID: "recipient-grant"}, nil)
	if _, err := PublishOpaqueFriendPrototypeEvent(context.Background(), db, &publicationTestBroker{}, scope,
		now.Add(2*time.Second), env.EventID, env.Ciphertext); !errors.Is(err, ErrOpaqueFriendDenied) {
		t.Fatalf("publish after revoke=%v", err)
	}
	if _, _, err := reserveOpaqueFixture(t, db, scope, now.Add(2*time.Second), limits, env); !errors.Is(err, ErrOpaqueFriendDenied) {
		t.Fatalf("retry after revoke=%v", err)
	}
}

func TestOpaqueFriendPrototypeRevocationDuringBrokerWriteKeepsJournalClosed(t *testing.T) {
	db, now, scope, limits, env := opaquePrototypeFixture(t)
	if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, env); err != nil {
		t.Fatal(err)
	}
	broker := &publicationTestBroker{firstLookup: func(context.Context) error {
		revokeTestGrant(t, db, now.Add(time.Second), Revocation{GrantID: "sender-grant"}, nil)
		return nil
	}}
	if _, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope, now.Add(2*time.Second),
		env.EventID, env.Ciphertext); !errors.Is(err, ErrOpaqueFriendDenied) {
		t.Fatalf("concurrent revoke must not finalize publication: %v", err)
	}
	if broker.puts != 1 {
		t.Fatalf("race fixture did not reach broker: puts=%d", broker.puts)
	}
	var sequence int64
	if err := db.QueryRowContext(t.Context(), `SELECT broker_sequence FROM relay_friend_opaque_events
		WHERE relay_id=? AND generation_id=? AND event_id=?`, scope.RelayID, scope.GenerationID,
		env.EventID).Scan(&sequence); err != nil || sequence != 0 {
		t.Fatalf("revoked publication must remain unacknowledged: sequence=%d err=%v", sequence, err)
	}
}
