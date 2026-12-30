package relaypolicy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math"
	"time"
)

// The v4/schema2 ledger requires a stopped Host migration. Stock mailbox
// construction still keeps the opaque path disabled pending Client and Signal
// qualification.
var (
	ErrOpaqueFriendDenied   = errors.New("opaque friend event denied")
	ErrOpaqueFriendConflict = errors.New("opaque friend event conflicts with retained bytes")
	ErrOpaqueFriendCapacity = errors.New("opaque friend event capacity exceeded")
	ErrOpaqueFriendJournal  = errors.New("opaque friend event journal inconsistent")
)

const MaxOpaqueFriendEventLifetime = 30 * 24 * time.Hour

type OpaqueFriendLimits struct {
	MaxCapabilities int64
	// Retained issuer rows, including revoked and expired credentials, count
	// toward this exact-request limit. Zero keeps legacy isolated fixtures.
	MaxCapabilitiesPerRequest int64
	MaxRetainedEvents         int64
	MaxEventsPerCapability    int64
	MaxEnvelopeBytes          int64
	MaxReservedBytes          int64
	MaxLifetime               time.Duration
}

type OpaqueFriendCapability struct {
	RequestID                                        string
	SenderID, SenderDeviceID, SenderGrantID          string
	RecipientID, RecipientDeviceID, RecipientGrantID string
	SecretDigest                                     [32]byte
	ExpiresAt                                        time.Time
}

// The same envelope is used for every opaque semantic kind. Neither the
// journal nor the broker key contains request/withdraw or any plaintext kind.
type OpaqueFriendEnvelope struct {
	RequestID                               string
	SenderID, SenderDeviceID, SenderGrantID string
	RecipientID, RecipientDeviceID          string
	EventID                                 string
	Capability                              string
	ExpiresAt                               time.Time
	Ciphertext                              []byte
}

type OpaqueFriendRecord struct {
	SenderID, SenderDeviceID, RecipientID, RecipientDeviceID string
	EventID, CapabilityDigest                                string
	Digest                                                   [32]byte
	CiphertextBytes                                          int64
	ExpiresAt                                                time.Time
	Sequence                                                 uint64
	Acknowledged                                             bool
	Released                                                 bool
}

// InstallOpaqueFriendPrototypeSchema is called by isolated QA and the stopped
// migration verifier. Runtime issuance remains disabled until Host v4 launch,
// reset and restore are qualified.
func InstallOpaqueFriendPrototypeSchema(ctx context.Context, tx *sql.Tx) error {
	if tx == nil {
		return ErrOpaqueFriendDenied
	}
	_, err := tx.ExecContext(ctx, `
		CREATE TABLE relay_friend_opaque_capabilities (
			relay_id TEXT NOT NULL, generation_id TEXT NOT NULL, secret_digest BLOB NOT NULL,
			request_id TEXT NOT NULL,
			sender_id TEXT NOT NULL, sender_device_id TEXT NOT NULL, sender_grant_id TEXT NOT NULL,
			recipient_id TEXT NOT NULL, recipient_device_id TEXT NOT NULL, recipient_grant_id TEXT NOT NULL,
			issued_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL,
			revoked_at_ms INTEGER NOT NULL DEFAULT 0 CHECK (revoked_at_ms >= 0),
			PRIMARY KEY (relay_id, generation_id, secret_digest),
			CHECK (length(secret_digest) = 32), CHECK (expires_at_ms > issued_at_ms)
		) STRICT, WITHOUT ROWID;
		CREATE TABLE relay_friend_opaque_events (
			relay_id TEXT NOT NULL, generation_id TEXT NOT NULL, event_id TEXT NOT NULL,
			secret_digest BLOB NOT NULL, sender_id TEXT NOT NULL, sender_device_id TEXT NOT NULL,
			recipient_id TEXT NOT NULL, recipient_device_id TEXT NOT NULL,
			ciphertext_digest BLOB NOT NULL, ciphertext_bytes INTEGER NOT NULL,
			expires_at_ms INTEGER NOT NULL, broker_sequence INTEGER NOT NULL DEFAULT 0,
			acknowledged INTEGER NOT NULL DEFAULT 0 CHECK (acknowledged IN (0,1)),
			PRIMARY KEY (relay_id, generation_id, event_id),
			FOREIGN KEY (relay_id, generation_id, secret_digest)
				REFERENCES relay_friend_opaque_capabilities (relay_id, generation_id, secret_digest),
			CHECK (length(secret_digest) = 32), CHECK (length(ciphertext_digest) = 32),
			CHECK (ciphertext_bytes > 0), CHECK (broker_sequence >= 0)
		) STRICT, WITHOUT ROWID;
		CREATE INDEX relay_friend_opaque_recipient ON relay_friend_opaque_events
			(relay_id, generation_id, recipient_id, recipient_device_id, broker_sequence, event_id)
			WHERE broker_sequence>0 AND acknowledged=0;
		CREATE TABLE relay_friend_opaque_receipts (
			relay_id TEXT NOT NULL, generation_id TEXT NOT NULL, event_id TEXT NOT NULL,
			receipt_id TEXT NOT NULL, sender_id TEXT NOT NULL, sender_device_id TEXT NOT NULL,
			recipient_id TEXT NOT NULL, recipient_device_id TEXT NOT NULL,
			ciphertext_digest BLOB NOT NULL, ciphertext_bytes INTEGER NOT NULL,
			expires_at_ms INTEGER NOT NULL, broker_sequence INTEGER NOT NULL DEFAULT 0,
			acknowledged INTEGER NOT NULL DEFAULT 0 CHECK (acknowledged IN (0,1)),
			PRIMARY KEY (relay_id, generation_id, event_id),
			UNIQUE (relay_id, generation_id, receipt_id),
			FOREIGN KEY (relay_id, generation_id, event_id)
				REFERENCES relay_friend_opaque_events (relay_id, generation_id, event_id),
			CHECK (length(ciphertext_digest) = 32), CHECK (ciphertext_bytes > 0),
			CHECK (broker_sequence >= 0)
		) STRICT, WITHOUT ROWID;
		CREATE INDEX relay_friend_opaque_receipt_recipient ON relay_friend_opaque_receipts
			(relay_id, generation_id, recipient_id, recipient_device_id, broker_sequence, receipt_id)
			WHERE broker_sequence>0 AND acknowledged=0;
		CREATE TABLE relay_friend_opaque_event_released (
			relay_id TEXT NOT NULL, generation_id TEXT NOT NULL, event_id TEXT NOT NULL,
			released_at_ms INTEGER NOT NULL CHECK (released_at_ms > 0),
			PRIMARY KEY (relay_id, generation_id, event_id),
			FOREIGN KEY (relay_id, generation_id, event_id)
				REFERENCES relay_friend_opaque_events (relay_id, generation_id, event_id)
		) STRICT, WITHOUT ROWID;
		CREATE TABLE relay_friend_opaque_receipt_released (
			relay_id TEXT NOT NULL, generation_id TEXT NOT NULL, event_id TEXT NOT NULL,
			released_at_ms INTEGER NOT NULL CHECK (released_at_ms > 0),
			PRIMARY KEY (relay_id, generation_id, event_id),
			FOREIGN KEY (relay_id, generation_id, event_id)
				REFERENCES relay_friend_opaque_receipts (relay_id, generation_id, event_id)
		) STRICT, WITHOUT ROWID;
	`)
	return err
}

func requireOpaqueFriendLedgerSchema(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT name,type,strict FROM pragma_table_list
		WHERE schema='main' AND name IN ('relay_friend_opaque_capabilities','relay_friend_opaque_events',
			'relay_friend_opaque_receipts','relay_friend_opaque_event_released','relay_friend_opaque_receipt_released')`)
	if err != nil {
		return err
	}
	defer rows.Close()
	seen := make(map[string]bool, 5)
	for rows.Next() {
		var name, kind string
		var strict bool
		if err := rows.Scan(&name, &kind, &strict); err != nil {
			return err
		}
		if kind != "table" || !strict {
			return ErrUnsupportedSchema
		}
		seen[name] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !seen["relay_friend_opaque_capabilities"] || !seen["relay_friend_opaque_events"] ||
		!seen["relay_friend_opaque_receipts"] || !seen["relay_friend_opaque_event_released"] ||
		!seen["relay_friend_opaque_receipt_released"] {
		return ErrUnsupportedSchema
	}
	return nil
}

func validOpaqueFriendLimits(limits OpaqueFriendLimits) bool {
	return limits.MaxCapabilities > 0 && limits.MaxRetainedEvents > 0 && limits.MaxEventsPerCapability > 0 &&
		limits.MaxCapabilitiesPerRequest >= 0 && limits.MaxCapabilitiesPerRequest <= limits.MaxCapabilities &&
		limits.MaxEnvelopeBytes > 0 && limits.MaxReservedBytes >= limits.MaxEnvelopeBytes &&
		limits.MaxLifetime > 0 && limits.MaxLifetime <= MaxOpaqueFriendEventLifetime
}

func validOpaqueFriendPair(senderID, senderDeviceID, recipientID, recipientDeviceID string) bool {
	return validGrantID(senderID) && validGrantID(recipientID) && senderID != recipientID &&
		validFriendRequestDeviceID(senderDeviceID) && validFriendRequestDeviceID(recipientDeviceID)
}

// The trusted issuer provides only a digest. It must not expose the recipient's
// grant or original invitation bearer to the sender. Issuance is unactivated.
func RecordOpaqueFriendPrototypeCapability(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	now time.Time, limits OpaqueFriendLimits, capability OpaqueFriendCapability) error {
	nowMS, expiresMS := now.UnixMilli(), capability.ExpiresAt.UnixMilli()
	if tx == nil || !scope.valid() || !validOpaqueFriendLimits(limits) || nowMS <= 0 ||
		capability.SecretDigest == [32]byte{} || !validGrantID(capability.RequestID) ||
		!validOpaqueFriendPair(capability.SenderID, capability.SenderDeviceID,
			capability.RecipientID, capability.RecipientDeviceID) ||
		!validGrantID(capability.SenderGrantID) || !validGrantID(capability.RecipientGrantID) ||
		expiresMS <= nowMS || expiresMS-nowMS > limits.MaxLifetime.Milliseconds() {
		return ErrOpaqueFriendDenied
	}
	for _, basis := range [][2]string{{capability.SenderID, capability.SenderGrantID},
		{capability.RecipientID, capability.RecipientGrantID}} {
		until, err := ActiveGrantExpiry(ctx, tx, nowMS, basis[0], basis[1])
		if err != nil || expiresMS > until {
			return ErrOpaqueFriendDenied
		}
	}
	var existing OpaqueFriendCapability
	var existingExpiry, revokedMS int64
	err := tx.QueryRowContext(ctx, `SELECT request_id,sender_id,sender_device_id,sender_grant_id,
		recipient_id,recipient_device_id,recipient_grant_id,expires_at_ms,revoked_at_ms
		FROM relay_friend_opaque_capabilities WHERE relay_id=? AND generation_id=? AND secret_digest=?`,
		scope.RelayID, scope.GenerationID, capability.SecretDigest[:]).Scan(&existing.RequestID, &existing.SenderID,
		&existing.SenderDeviceID, &existing.SenderGrantID, &existing.RecipientID,
		&existing.RecipientDeviceID, &existing.RecipientGrantID, &existingExpiry, &revokedMS)
	if err == nil {
		if revokedMS != 0 {
			return ErrOpaqueFriendDenied
		}
		if existing.RequestID != capability.RequestID || existing.SenderID != capability.SenderID || existing.SenderDeviceID != capability.SenderDeviceID ||
			existing.SenderGrantID != capability.SenderGrantID || existing.RecipientID != capability.RecipientID ||
			existing.RecipientDeviceID != capability.RecipientDeviceID ||
			existing.RecipientGrantID != capability.RecipientGrantID || existingExpiry != expiresMS {
			return ErrOpaqueFriendConflict
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var retained int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_friend_opaque_capabilities
		WHERE relay_id=? AND generation_id=?`, scope.RelayID, scope.GenerationID).Scan(&retained); err != nil {
		return err
	}
	if retained >= limits.MaxCapabilities {
		return ErrOpaqueFriendCapacity
	}
	if limits.MaxCapabilitiesPerRequest > 0 {
		var perRequest int64
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_friend_opaque_capabilities
			WHERE relay_id=? AND generation_id=? AND request_id=?`,
			scope.RelayID, scope.GenerationID, capability.RequestID).Scan(&perRequest); err != nil {
			return err
		}
		if perRequest >= limits.MaxCapabilitiesPerRequest {
			return ErrOpaqueFriendCapacity
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO relay_friend_opaque_capabilities
		(relay_id,generation_id,secret_digest,request_id,sender_id,sender_device_id,sender_grant_id,
		recipient_id,recipient_device_id,recipient_grant_id,issued_at_ms,expires_at_ms)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		scope.RelayID, scope.GenerationID, capability.SecretDigest[:], capability.RequestID, capability.SenderID,
		capability.SenderDeviceID, capability.SenderGrantID, capability.RecipientID,
		capability.RecipientDeviceID, capability.RecipientGrantID, nowMS, expiresMS)
	return err
}

// RevokeOpaqueFriendPrototypeCapability preserves the digest and its event
// tombstones. Only a host-authorized caller holding the protected writer may
// invoke this policy operation; it does not authorize or expose a live route.
func RevokeOpaqueFriendPrototypeCapability(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	now time.Time, capability OpaqueFriendCapability) (bool, error) {
	if tx == nil || !scope.valid() || now.UnixMilli() <= 0 || capability.SecretDigest == [32]byte{} ||
		!validGrantID(capability.RequestID) ||
		!validOpaqueFriendPair(capability.SenderID, capability.SenderDeviceID,
			capability.RecipientID, capability.RecipientDeviceID) {
		return false, ErrOpaqueFriendDenied
	}
	var senderGrant, recipientGrant string
	var revokedMS int64
	err := tx.QueryRowContext(ctx, `SELECT sender_grant_id,recipient_grant_id,revoked_at_ms
		FROM relay_friend_opaque_capabilities WHERE relay_id=? AND generation_id=? AND secret_digest=?
		AND request_id=? AND sender_id=? AND sender_device_id=? AND recipient_id=? AND recipient_device_id=?`,
		scope.RelayID, scope.GenerationID, capability.SecretDigest[:], capability.RequestID, capability.SenderID,
		capability.SenderDeviceID, capability.RecipientID, capability.RecipientDeviceID).
		Scan(&senderGrant, &recipientGrant, &revokedMS)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrOpaqueFriendDenied
	}
	if err != nil {
		return false, err
	}
	if senderGrant != capability.SenderGrantID || recipientGrant != capability.RecipientGrantID {
		return false, ErrOpaqueFriendDenied
	}
	if revokedMS != 0 {
		return false, nil
	}
	result, err := tx.ExecContext(ctx, `UPDATE relay_friend_opaque_capabilities SET revoked_at_ms=?
		WHERE relay_id=? AND generation_id=? AND secret_digest=? AND revoked_at_ms=0`,
		now.UnixMilli(), scope.RelayID, scope.GenerationID, capability.SecretDigest[:])
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return false, ErrOpaqueFriendJournal
	}
	return true, nil
}

func opaqueSecretDigest(bearer string) ([32]byte, error) {
	if len(bearer) != base64.RawURLEncoding.EncodedLen(32) {
		return [32]byte{}, ErrOpaqueFriendDenied
	}
	bytes, err := base64.RawURLEncoding.Strict().DecodeString(bearer)
	if err != nil || len(bytes) != 32 || base64.RawURLEncoding.EncodeToString(bytes) != bearer {
		return [32]byte{}, ErrOpaqueFriendDenied
	}
	digest := sha256.Sum256(bytes)
	clear(bytes)
	return digest, nil
}

func readOpaqueFriendRecord(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	eventID string) (OpaqueFriendRecord, error) {
	var row OpaqueFriendRecord
	var digest, secret []byte
	var expiresMS, sequence, acknowledged, released int64
	err := tx.QueryRowContext(ctx, `SELECT sender_id,sender_device_id,recipient_id,recipient_device_id,
		secret_digest,ciphertext_digest,ciphertext_bytes,expires_at_ms,broker_sequence,acknowledged,
		EXISTS(SELECT 1 FROM main.relay_friend_opaque_event_released AS r WHERE r.relay_id=e.relay_id
			AND r.generation_id=e.generation_id AND r.event_id=e.event_id)
		FROM relay_friend_opaque_events AS e WHERE relay_id=? AND generation_id=? AND event_id=?`,
		scope.RelayID, scope.GenerationID, eventID).Scan(&row.SenderID, &row.SenderDeviceID,
		&row.RecipientID, &row.RecipientDeviceID, &secret, &digest, &row.CiphertextBytes, &expiresMS, &sequence,
		&acknowledged, &released)
	if err != nil {
		return row, err
	}
	if len(secret) != 32 || len(digest) != 32 || sequence < 0 || row.CiphertextBytes <= 0 ||
		(acknowledged != 0 && acknowledged != 1) || (released != 0 && released != 1) {
		return OpaqueFriendRecord{}, ErrOpaqueFriendJournal
	}
	copy(row.Digest[:], digest)
	row.CapabilityDigest = hex.EncodeToString(secret)
	row.EventID, row.ExpiresAt, row.Sequence = eventID, time.UnixMilli(expiresMS), uint64(sequence)
	row.Acknowledged = acknowledged == 1
	row.Released = released == 1
	return row, nil
}

// ReserveOpaqueFriendPrototypeEvent requires an immediate protected writer.
// A caller has already authenticated the exact sender device on pinned TLS.
// Duplicate only means that the *same* bytes were reserved; it is not delivery.
func ReserveOpaqueFriendPrototypeEvent(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	now time.Time, limits OpaqueFriendLimits, envelope OpaqueFriendEnvelope) (OpaqueFriendRecord, bool, error) {
	size, nowMS, expiresMS := int64(len(envelope.Ciphertext)), now.UnixMilli(), envelope.ExpiresAt.UnixMilli()
	if tx == nil || !scope.valid() || !validOpaqueFriendLimits(limits) || nowMS <= 0 ||
		!validOpaqueFriendPair(envelope.SenderID, envelope.SenderDeviceID,
			envelope.RecipientID, envelope.RecipientDeviceID) || !validGrantID(envelope.SenderGrantID) ||
		!validGrantID(envelope.EventID) || !validGrantID(envelope.RequestID) ||
		size <= 0 || expiresMS <= nowMS ||
		expiresMS-nowMS > limits.MaxLifetime.Milliseconds() {
		return OpaqueFriendRecord{}, false, ErrOpaqueFriendDenied
	}
	if size > limits.MaxEnvelopeBytes {
		return OpaqueFriendRecord{}, false, ErrOpaqueFriendCapacity
	}
	secret, err := opaqueSecretDigest(envelope.Capability)
	if err != nil {
		return OpaqueFriendRecord{}, false, err
	}
	var cap OpaqueFriendCapability
	var issuedMS, capExpiresMS, revokedMS int64
	err = tx.QueryRowContext(ctx, `SELECT request_id,sender_id,sender_device_id,sender_grant_id,recipient_id,
		recipient_device_id,recipient_grant_id,issued_at_ms,expires_at_ms,revoked_at_ms
		FROM relay_friend_opaque_capabilities WHERE relay_id=? AND generation_id=? AND secret_digest=?`,
		scope.RelayID, scope.GenerationID, secret[:]).Scan(&cap.RequestID, &cap.SenderID, &cap.SenderDeviceID,
		&cap.SenderGrantID, &cap.RecipientID, &cap.RecipientDeviceID, &cap.RecipientGrantID,
		&issuedMS, &capExpiresMS, &revokedMS)
	if errors.Is(err, sql.ErrNoRows) {
		return OpaqueFriendRecord{}, false, ErrOpaqueFriendDenied
	}
	if err != nil {
		return OpaqueFriendRecord{}, false, err
	}
	if cap.RequestID != envelope.RequestID || cap.SenderID != envelope.SenderID || cap.SenderDeviceID != envelope.SenderDeviceID ||
		cap.SenderGrantID != envelope.SenderGrantID || cap.RecipientID != envelope.RecipientID ||
		cap.RecipientDeviceID != envelope.RecipientDeviceID || nowMS < issuedMS || expiresMS > capExpiresMS ||
		revokedMS != 0 {
		return OpaqueFriendRecord{}, false, ErrOpaqueFriendDenied
	}
	for _, basis := range [][2]string{{cap.SenderID, cap.SenderGrantID},
		{cap.RecipientID, cap.RecipientGrantID}} {
		until, err := ActiveGrantExpiry(ctx, tx, nowMS, basis[0], basis[1])
		if err != nil || expiresMS > until {
			return OpaqueFriendRecord{}, false, ErrOpaqueFriendDenied
		}
	}
	digest := sha256.Sum256(envelope.Ciphertext)
	row, err := readOpaqueFriendRecord(ctx, tx, scope, envelope.EventID)
	if err == nil {
		if row.Released {
			return OpaqueFriendRecord{}, false, ErrOpaqueFriendConflict
		}
		if row.CapabilityDigest != hex.EncodeToString(secret[:]) || row.SenderID != envelope.SenderID ||
			row.SenderDeviceID != envelope.SenderDeviceID || row.RecipientID != envelope.RecipientID ||
			row.RecipientDeviceID != envelope.RecipientDeviceID || row.ExpiresAt.UnixMilli() != expiresMS ||
			row.CiphertextBytes != size || row.Digest != digest {
			return OpaqueFriendRecord{}, false, ErrOpaqueFriendConflict
		}
		return row, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return OpaqueFriendRecord{}, false, err
	}
	var retained, used, reserved int64
	err = tx.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM relay_friend_opaque_events WHERE relay_id=? AND generation_id=?),
		(SELECT COUNT(*) FROM relay_friend_opaque_events WHERE relay_id=? AND generation_id=? AND secret_digest=?),
		(SELECT COALESCE(SUM(e.ciphertext_bytes),0) FROM relay_friend_opaque_events AS e
			LEFT JOIN relay_friend_opaque_event_released AS r USING (relay_id,generation_id,event_id)
			WHERE e.relay_id=? AND e.generation_id=? AND r.event_id IS NULL) +
		(SELECT COALESCE(SUM(e.ciphertext_bytes),0) FROM relay_friend_opaque_receipts AS e
			LEFT JOIN relay_friend_opaque_receipt_released AS r USING (relay_id,generation_id,event_id)
			WHERE e.relay_id=? AND e.generation_id=? AND r.event_id IS NULL)`,
		scope.RelayID, scope.GenerationID, scope.RelayID, scope.GenerationID, secret[:],
		scope.RelayID, scope.GenerationID, scope.RelayID, scope.GenerationID).
		Scan(&retained, &used, &reserved)
	if err != nil {
		return OpaqueFriendRecord{}, false, err
	}
	if retained >= limits.MaxRetainedEvents || used >= limits.MaxEventsPerCapability ||
		reserved > limits.MaxReservedBytes-size {
		return OpaqueFriendRecord{}, false, ErrOpaqueFriendCapacity
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO relay_friend_opaque_events
		(relay_id,generation_id,event_id,secret_digest,sender_id,sender_device_id,
		 recipient_id,recipient_device_id,ciphertext_digest,ciphertext_bytes,expires_at_ms)
		 VALUES (?,?,?,?,?,?,?,?,?,?,?)`, scope.RelayID, scope.GenerationID, envelope.EventID, secret[:],
		envelope.SenderID, envelope.SenderDeviceID, envelope.RecipientID, envelope.RecipientDeviceID,
		digest[:], size, expiresMS)
	if err != nil {
		return OpaqueFriendRecord{}, false, err
	}
	return OpaqueFriendRecord{SenderID: envelope.SenderID, SenderDeviceID: envelope.SenderDeviceID,
		RecipientID: envelope.RecipientID, RecipientDeviceID: envelope.RecipientDeviceID,
		EventID: envelope.EventID, CapabilityDigest: hex.EncodeToString(secret[:]), Digest: digest,
		CiphertextBytes: size, ExpiresAt: envelope.ExpiresAt}, false, nil
}

func OpaqueFriendPrototypeBrokerKey(scope FriendCodeScope, eventID string) (string, error) {
	if !scope.valid() || !validGrantID(eventID) {
		return "", ErrOpaqueFriendDenied
	}
	digest := sha256.Sum256([]byte("pawtalk-friend-opaque-event-v2\x00" + scope.RelayID + "\x00" +
		scope.GenerationID + "\x00" + eventID))
	return hex.EncodeToString(digest[:]), nil
}

func opaqueFriendPrototypeAuthorized(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	now time.Time, row OpaqueFriendRecord) error {
	if row.Released {
		return ErrOpaqueFriendDenied
	}
	secret, err := hex.DecodeString(row.CapabilityDigest)
	if err != nil || len(secret) != 32 {
		return ErrOpaqueFriendJournal
	}
	var sender, senderDevice, senderGrant, recipient, recipientDevice, recipientGrant string
	var issuedMS, expiresMS, revokedMS int64
	err = tx.QueryRowContext(ctx, `SELECT sender_id,sender_device_id,sender_grant_id,recipient_id,
		recipient_device_id,recipient_grant_id,issued_at_ms,expires_at_ms,revoked_at_ms
		FROM relay_friend_opaque_capabilities WHERE relay_id=? AND generation_id=? AND secret_digest=?`,
		scope.RelayID, scope.GenerationID, secret).Scan(&sender, &senderDevice, &senderGrant,
		&recipient, &recipientDevice, &recipientGrant, &issuedMS, &expiresMS, &revokedMS)
	if err != nil || sender != row.SenderID || senderDevice != row.SenderDeviceID ||
		recipient != row.RecipientID || recipientDevice != row.RecipientDeviceID ||
		revokedMS != 0 || now.UnixMilli() < issuedMS || now.UnixMilli() >= expiresMS ||
		row.ExpiresAt.UnixMilli() > expiresMS {
		return ErrOpaqueFriendDenied
	}
	for _, basis := range [][2]string{{sender, senderGrant}, {recipient, recipientGrant}} {
		until, err := ActiveGrantExpiry(ctx, tx, now.UnixMilli(), basis[0], basis[1])
		if err != nil || row.ExpiresAt.UnixMilli() > until {
			return ErrOpaqueFriendDenied
		}
	}
	return nil
}

// PublishOpaqueFriendPrototypeEvent checks broker readback before recording
// PubAck. Ambiguous broker errors leave the reservation charged for exact retry.
func PublishOpaqueFriendPrototypeEvent(ctx context.Context, db *sql.DB, broker FriendRequestBroker,
	scope FriendCodeScope, clock func() time.Time, eventID string, ciphertext []byte) (uint64, error) {
	if db == nil || broker == nil || clock == nil || len(ciphertext) == 0 {
		return 0, ErrOpaqueFriendDenied
	}
	now := clock()
	if now.UnixMilli() <= 0 {
		return 0, ErrOpaqueFriendDenied
	}
	key, err := OpaqueFriendPrototypeBrokerKey(scope, eventID)
	if err != nil {
		return 0, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	row, err := readOpaqueFriendRecord(ctx, tx, scope, eventID)
	if err == nil && (!row.ExpiresAt.After(now) || row.CiphertextBytes != int64(len(ciphertext)) ||
		row.Digest != sha256.Sum256(ciphertext)) {
		err = ErrOpaqueFriendConflict
	}
	if err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	if err := opaqueFriendPrototypeAuthorized(ctx, tx, scope, now, row); err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	stored, err := broker.Lookup(ctx, key)
	if err != nil {
		return 0, err
	}
	if stored == nil {
		if row.Sequence != 0 {
			return 0, ErrOpaqueFriendJournal
		}
		putErr := broker.PutIfAbsent(ctx, key, bytes.Clone(ciphertext), row.ExpiresAt)
		stored, err = broker.Lookup(ctx, key)
		if err != nil || stored == nil {
			return 0, errors.Join(ErrOpaqueFriendJournal, putErr, err)
		}
	}
	if stored.Sequence == 0 || stored.Sequence > math.MaxInt64 || stored.CiphertextBytes != row.CiphertextBytes ||
		stored.CiphertextDigest != row.Digest || !stored.ExpiresAt.Equal(row.ExpiresAt) ||
		(row.Sequence != 0 && row.Sequence != stored.Sequence) {
		return 0, ErrOpaqueFriendConflict
	}
	// The final writer may wait behind another SQLite writer after broker I/O.
	// Read the trusted clock only after that wait and the exact row read.
	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	current, err := readOpaqueFriendRecord(ctx, tx, scope, eventID)
	if err != nil || current != row {
		return 0, ErrOpaqueFriendJournal
	}
	last := now
	checkCurrent := func() error {
		fresh := clock()
		if fresh.UnixMilli() <= 0 || fresh.Before(last) || !current.ExpiresAt.After(fresh) {
			return ErrOpaqueFriendDenied
		}
		last = fresh
		return opaqueFriendPrototypeAuthorized(ctx, tx, scope, fresh, current)
	}
	if err := checkCurrent(); err != nil {
		return 0, err
	}
	if row.Sequence == 0 {
		result, err := tx.ExecContext(ctx, `UPDATE relay_friend_opaque_events SET broker_sequence=?
			WHERE relay_id=? AND generation_id=? AND event_id=? AND broker_sequence=0`,
			stored.Sequence, scope.RelayID, scope.GenerationID, eventID)
		if err != nil {
			return 0, err
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 1 {
			return 0, ErrOpaqueFriendJournal
		}
	}
	if err := checkCurrent(); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	// Commit can itself stall on storage. An expired result is never reported as
	// successful even if SQLite committed just before this final clock read.
	// The caller must treat that result as ambiguous and retry only the same
	// event ID and ciphertext; it must not create another logical event.
	finished := clock()
	if finished.UnixMilli() <= 0 || finished.Before(last) || !current.ExpiresAt.After(finished) {
		return 0, ErrOpaqueFriendDenied
	}
	return stored.Sequence, nil
}
