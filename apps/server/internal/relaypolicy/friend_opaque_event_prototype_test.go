package relaypolicy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestRelayPolicySchemaTwoRequiresAllStrictPreacceptTables(t *testing.T) {
	db := newGrantTestDB(t)
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := InstallOpaqueFriendPrototypeSchema(t.Context(), tx); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(t.Context(), `UPDATE main.relay_policy_schema SET version=2 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(t.Context(), tx); err != nil {
		t.Fatalf("current Server rejected qualified schema 2: %v", err)
	}
	if _, err := tx.ExecContext(t.Context(), `DROP TABLE main.relay_friend_opaque_receipts`); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(t.Context(), tx); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("missing receipt ledger accepted: %v", err)
	}
	if _, err := tx.ExecContext(t.Context(), `CREATE TABLE main.relay_friend_opaque_receipts (id TEXT) STRICT`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(t.Context(), `DROP TABLE main.relay_friend_opaque_events`); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(t.Context(), tx); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("partial schema 2 accepted: %v", err)
	}
}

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
	cap := OpaqueFriendCapability{RequestID: "original-request", SenderID: "sender", SenderDeviceID: opaqueDevice('a'), SenderGrantID: "sender-grant",
		RecipientID: "recipient", RecipientDeviceID: opaqueDevice('b'), RecipientGrantID: "recipient-grant",
		SecretDigest: sha256.Sum256(secret), ExpiresAt: now.Add(30 * time.Minute)}
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		return RecordOpaqueFriendPrototypeCapability(t.Context(), tx, scope, now, limits, cap)
	}); err != nil {
		t.Fatal(err)
	}
	env := OpaqueFriendEnvelope{RequestID: cap.RequestID, SenderID: cap.SenderID, SenderDeviceID: cap.SenderDeviceID,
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

func opaqueFixedClock(now time.Time) func() time.Time { return func() time.Time { return now } }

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
	seq, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope, opaqueFixedClock(now), env.EventID, env.Ciphertext)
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
	seq, err = PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope, opaqueFixedClock(now), env.EventID, env.Ciphertext)
	if err != nil || seq != 41 || broker.puts != 1 {
		t.Fatalf("restart retry: seq=%d puts=%d err=%v", seq, broker.puts, err)
	}
	if _, err = PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope, opaqueFixedClock(now), env.EventID, changed.Ciphertext); !errors.Is(err, ErrOpaqueFriendConflict) {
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
		"request":  func(e *OpaqueFriendEnvelope) { e.RequestID = "other-request" },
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
		opaqueFixedClock(now.Add(2*time.Second)), env.EventID, env.Ciphertext); !errors.Is(err, ErrOpaqueFriendDenied) {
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
	if _, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope, opaqueFixedClock(now.Add(2*time.Second)),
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

func TestOpaqueFriendPrototypeCapabilityRetryAndExplicitRevocation(t *testing.T) {
	db, now, scope, limits, env := opaquePrototypeFixture(t)
	secret, err := base64.RawURLEncoding.DecodeString(env.Capability)
	if err != nil {
		t.Fatal(err)
	}
	cap := OpaqueFriendCapability{RequestID: env.RequestID, SenderID: env.SenderID, SenderDeviceID: env.SenderDeviceID,
		SenderGrantID: env.SenderGrantID, RecipientID: env.RecipientID,
		RecipientDeviceID: env.RecipientDeviceID, RecipientGrantID: "recipient-grant",
		SecretDigest: sha256.Sum256(secret), ExpiresAt: now.Add(30 * time.Minute)}
	limits.MaxCapabilities = 1
	for retry := 0; retry < 2; retry++ {
		if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
			return RecordOpaqueFriendPrototypeCapability(t.Context(), tx, scope, now.Add(time.Second), limits, cap)
		}); err != nil {
			t.Fatalf("exact capability retry %d: %v", retry, err)
		}
	}
	changed := cap
	changed.RecipientDeviceID = opaqueDevice('c')
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		return RecordOpaqueFriendPrototypeCapability(t.Context(), tx, scope, now.Add(time.Second), limits, changed)
	}); !errors.Is(err, ErrOpaqueFriendConflict) {
		t.Fatalf("same bearer for changed pair=%v", err)
	}
	changed = cap
	changed.RequestID = "other-request"
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		return RecordOpaqueFriendPrototypeCapability(t.Context(), tx, scope, now.Add(time.Second), limits, changed)
	}); !errors.Is(err, ErrOpaqueFriendConflict) {
		t.Fatalf("same bearer for changed request=%v", err)
	}
	if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, env); err != nil {
		t.Fatal(err)
	}
	broker := &opaquePrototypeBroker{}
	if _, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope, opaqueFixedClock(now),
		env.EventID, env.Ciphertext); err != nil {
		t.Fatal(err)
	}
	wrong := cap
	wrong.RecipientDeviceID = opaqueDevice('c')
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		_, err := RevokeOpaqueFriendPrototypeCapability(t.Context(), tx, scope, now.Add(time.Second), wrong)
		return err
	}); !errors.Is(err, ErrOpaqueFriendDenied) {
		t.Fatalf("wrong-pair revoke=%v", err)
	}
	for retry := 0; retry < 2; retry++ {
		var changed bool
		if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
			var err error
			changed, err = RevokeOpaqueFriendPrototypeCapability(t.Context(), tx, scope,
				now.Add(time.Second), cap)
			return err
		}); err != nil || changed != (retry == 0) {
			t.Fatalf("revoke retry %d: changed=%v err=%v", retry, changed, err)
		}
	}
	if _, _, err := reserveOpaqueFixture(t, db, scope, now.Add(2*time.Second), limits, env); !errors.Is(err, ErrOpaqueFriendDenied) {
		t.Fatalf("reserve after revoke=%v", err)
	}
	if _, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope, opaqueFixedClock(now.Add(2*time.Second)),
		env.EventID, env.Ciphertext); !errors.Is(err, ErrOpaqueFriendDenied) {
		t.Fatalf("publish after revoke=%v", err)
	}
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		items, _, err := ListOpaqueFriendPrototypeEventsForDevice(t.Context(), tx, scope,
			now.Add(2*time.Second), env.RecipientID, env.RecipientDeviceID,
			"recipient-grant", OpaqueFriendPrototypeCursor{})
		if err != nil || len(items) != 0 {
			t.Fatalf("revoked inbox: count=%d err=%v", len(items), err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	target := FriendRequestDeliveryTarget{RequesterID: env.SenderID, RequestID: env.EventID,
		RecipientID: env.RecipientID, RecipientDeviceID: env.RecipientDeviceID, RequireAddress: true}
	gate := &deliveryTestGate{scope: scope, device: env.RecipientDeviceID, holdFor: 5 * time.Second,
		authority: FriendRequestRecipientAuthority{GrantID: "recipient-grant", ExpiresAt: now.Add(time.Hour)}}
	if err := DispatchOpaqueFriendPrototypeEvent(t.Context(), db, broker, gate, scope,
		func() time.Time { return now.Add(2 * time.Second) }, target,
		func(context.Context, []byte, time.Time) error { t.Fatal("revoked event delivered"); return nil }); !errors.Is(err, ErrOpaqueFriendDenied) || broker.gets != 0 {
		t.Fatalf("fetch after revoke: err=%v broker reads=%d", err, broker.gets)
	}
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		return AcknowledgeOpaqueFriendPrototypeTransport(t.Context(), tx, scope,
			now.Add(2*time.Second), target, "recipient-grant", sha256.Sum256(env.Ciphertext))
	}); !errors.Is(err, ErrOpaqueFriendDenied) {
		t.Fatalf("transport ack after revoke=%v", err)
	}
	var retained, revokedMS int64
	if err := db.QueryRowContext(t.Context(), `SELECT COUNT(*),MAX(c.revoked_at_ms)
		FROM relay_friend_opaque_events e JOIN relay_friend_opaque_capabilities c
		USING (relay_id,generation_id,secret_digest) WHERE e.relay_id=? AND e.generation_id=?`,
		scope.RelayID, scope.GenerationID).Scan(&retained, &revokedMS); err != nil ||
		retained != 1 || revokedMS != now.Add(time.Second).UnixMilli() {
		t.Fatalf("revocation must retain event evidence: count=%d at=%d err=%v", retained, revokedMS, err)
	}
	var databaseSeq int
	var databaseName, databasePath string
	if err := db.QueryRowContext(t.Context(), `PRAGMA database_list`).Scan(&databaseSeq,
		&databaseName, &databasePath); err != nil || databasePath == "" {
		t.Fatalf("database path: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = openGrantTestDB(t, databasePath)
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		changed, err := RevokeOpaqueFriendPrototypeCapability(t.Context(), tx, scope,
			now.Add(3*time.Second), cap)
		if changed || err != nil {
			t.Fatalf("reopened revoke changed=%v err=%v", changed, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		return RecordOpaqueFriendPrototypeCapability(t.Context(), tx, scope,
			now.Add(3*time.Second), limits, cap)
	}); !errors.Is(err, ErrOpaqueFriendDenied) {
		t.Fatalf("reissued revoked bearer after reopen=%v", err)
	}
}

func TestOpaqueFriendPrototypePublishRechecksFreshTimeAndPublishedRetryAuthority(t *testing.T) {
	t.Run("expiry during broker operation", func(t *testing.T) {
		db, now, scope, limits, env := opaquePrototypeFixture(t)
		if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, env); err != nil {
			t.Fatal(err)
		}
		fresh := now
		broker := &publicationTestBroker{firstLookup: func(context.Context) error {
			fresh = env.ExpiresAt.Add(time.Millisecond)
			return nil
		}}
		if _, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope,
			func() time.Time { return fresh }, env.EventID, env.Ciphertext); !errors.Is(err, ErrOpaqueFriendDenied) {
			t.Fatalf("expired broker handoff=%v", err)
		}
		if broker.puts != 1 {
			t.Fatalf("expected ambiguous broker bytes, puts=%d", broker.puts)
		}
		var sequence int64
		if err := db.QueryRowContext(t.Context(), `SELECT broker_sequence FROM relay_friend_opaque_events
			WHERE relay_id=? AND generation_id=? AND event_id=?`, scope.RelayID,
			scope.GenerationID, env.EventID).Scan(&sequence); err != nil || sequence != 0 {
			t.Fatalf("expired publication finalized: sequence=%d err=%v", sequence, err)
		}
	})
	t.Run("already published retry revoked during broker lookup", func(t *testing.T) {
		db, now, scope, limits, env := opaquePrototypeFixture(t)
		if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, env); err != nil {
			t.Fatal(err)
		}
		broker := &publicationTestBroker{}
		if _, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope,
			opaqueFixedClock(now), env.EventID, env.Ciphertext); err != nil {
			t.Fatal(err)
		}
		secret, err := base64.RawURLEncoding.DecodeString(env.Capability)
		if err != nil {
			t.Fatal(err)
		}
		cap := OpaqueFriendCapability{RequestID: env.RequestID, SenderID: env.SenderID, SenderDeviceID: env.SenderDeviceID,
			SenderGrantID: env.SenderGrantID, RecipientID: env.RecipientID,
			RecipientDeviceID: env.RecipientDeviceID, RecipientGrantID: "recipient-grant",
			SecretDigest: sha256.Sum256(secret), ExpiresAt: now.Add(30 * time.Minute)}
		fresh := now
		broker.lookups = 0
		broker.firstLookup = func(context.Context) error {
			fresh = now.Add(2 * time.Second)
			return grantTxn(t.Context(), db, func(tx *sql.Tx) error {
				changed, err := RevokeOpaqueFriendPrototypeCapability(t.Context(), tx, scope,
					now.Add(time.Second), cap)
				if !changed || err != nil {
					t.Fatalf("fixture revoke changed=%v err=%v", changed, err)
				}
				return nil
			})
		}
		if _, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope,
			func() time.Time { return fresh }, env.EventID, env.Ciphertext); !errors.Is(err, ErrOpaqueFriendDenied) {
			t.Fatalf("published retry after revoke=%v", err)
		}
		if broker.puts != 1 {
			t.Fatalf("duplicate retry republished bytes: puts=%d", broker.puts)
		}
	})
}

func TestOpaqueFriendPrototypePublishWriterWaitRechecksExpiry(t *testing.T) {
	for _, alreadyPublished := range []bool{false, true} {
		name := "new publication"
		if alreadyPublished {
			name = "published duplicate"
		}
		t.Run(name, func(t *testing.T) {
			db, now, scope, limits, env := opaquePrototypeFixture(t)
			if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, env); err != nil {
				t.Fatal(err)
			}
			broker := &publicationTestBroker{}
			if alreadyPublished {
				if _, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope,
					opaqueFixedClock(now), env.EventID, env.Ciphertext); err != nil {
					t.Fatal(err)
				}
				broker.lookups = 0
			}
			locked := make(chan struct{})
			released := make(chan struct{})
			earlyClock := make(chan struct{}, 1)
			var writer *sql.Tx
			broker.firstLookup = func(context.Context) error {
				var err error
				writer, err = db.BeginTx(t.Context(), nil)
				if err == nil {
					close(locked)
				}
				return err
			}
			var clockCalls atomic.Int32
			clock := func() time.Time {
				if clockCalls.Add(1) == 1 {
					return now
				}
				select {
				case <-released:
					return env.ExpiresAt.Add(time.Millisecond)
				default:
					select {
					case earlyClock <- struct{}{}:
					default:
					}
					return now
				}
			}
			finished := make(chan error, 1)
			go func() {
				_, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope,
					clock, env.EventID, env.Ciphertext)
				finished <- err
			}()
			select {
			case <-locked:
			case <-time.After(5 * time.Second):
				t.Fatal("broker did not acquire blocking writer")
			}
			early := false
			select {
			case <-earlyClock:
				early = true
			case <-time.After(200 * time.Millisecond):
			}
			close(released)
			if err := writer.Commit(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-finished:
				if !errors.Is(err, ErrOpaqueFriendDenied) {
					t.Fatalf("expired while waiting for writer=%v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("publish did not finish after releasing writer")
			}
			var sequence int64
			if err := db.QueryRowContext(t.Context(), `SELECT broker_sequence FROM relay_friend_opaque_events
				WHERE relay_id=? AND generation_id=? AND event_id=?`, scope.RelayID,
				scope.GenerationID, env.EventID).Scan(&sequence); err != nil {
				t.Fatal(err)
			}
			want := int64(0)
			if alreadyPublished {
				want = 41
			}
			if sequence != want {
				t.Fatalf("expired writer wait changed publication: sequence=%d want=%d", sequence, want)
			}
			if early {
				t.Fatal("final clock was read before acquiring the writer")
			}
		})
	}
}
