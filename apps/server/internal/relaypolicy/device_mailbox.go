package relaypolicy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

var (
	ErrDeviceEnvelopeUnavailable = errors.New("device envelope unavailable")
	ErrDeviceEnvelopeConflict    = errors.New("device envelope identifier already used")
	ErrDeviceMailboxFull         = errors.New("device mailbox reservation limit reached")
	ErrDeviceMailboxJournal      = errors.New("device mailbox journal is inconsistent")
)

type DeviceEnvelopeKey struct {
	SenderID       string
	SenderDeviceID string
	EnvelopeID     string
}

type DeviceEnvelopeAddress struct {
	DeviceEnvelopeKey
	RecipientID       string
	RecipientDeviceID string
}

const OwnDeviceEnvelopePrefix = "own-"

func validDeviceEnvelopeStorageID(value string) bool {
	wire, own := strings.CutPrefix(value, OwnDeviceEnvelopePrefix)
	if !own {
		return validGrantID(value)
	}
	decoded, err := hex.DecodeString(wire)
	return len(decoded) == sha256.Size && err == nil && hex.EncodeToString(decoded) == wire
}

func (address DeviceEnvelopeAddress) valid() bool {
	return validGrantID(address.SenderID) && validGrantID(address.SenderDeviceID) && validDeviceEnvelopeStorageID(address.EnvelopeID) &&
		validGrantID(address.RecipientID) && validGrantID(address.RecipientDeviceID) &&
		(!strings.HasPrefix(address.EnvelopeID, OwnDeviceEnvelopePrefix) ||
			address.SenderID == address.RecipientID && address.SenderDeviceID != address.RecipientDeviceID)
}

type DeviceEnvelope struct {
	DeviceEnvelopeAddress
	SenderGrantID    string
	RecipientGrantID string
	ExpiresAt        time.Time
	Ciphertext       []byte
}

type DeviceMailboxRecord struct {
	DeviceEnvelopeAddress
	SenderGrantID    string
	RecipientGrantID string
	ExpiresAt        time.Time
	CiphertextBytes  int64
	CiphertextDigest [sha256.Size]byte
	Sequence         uint64
}

// ReserveDeviceEnvelope requires an immediate writer transaction. The caller
// authenticates the devices and scope and supplies an already bounded absolute
// deadline. Roll back on error and commit before sending ciphertext to the broker.
func ReserveDeviceEnvelope(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	limits FriendRequestQueueLimits, envelope DeviceEnvelope) (DeviceMailboxRecord, error) {
	return ReserveDeviceEnvelopeChecked(ctx, tx, scope, now, limits, envelope, nil)
}

func ReserveDeviceEnvelopeChecked(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	limits FriendRequestQueueLimits, envelope DeviceEnvelope, checkNew CheckNewGrantWork) (DeviceMailboxRecord, error) {
	size := int64(len(envelope.Ciphertext))
	maxRetained := limits.MaxRetainedReservations
	if maxRetained == 0 {
		maxRetained = limits.MaxReservations
	}
	nowMS, expiryMS := now.UnixMilli(), envelope.ExpiresAt.UnixMilli()
	if tx == nil || !scope.valid() || !envelope.DeviceEnvelopeAddress.valid() || nowMS <= 0 || expiryMS <= nowMS ||
		!validGrantID(envelope.SenderGrantID) || !validGrantID(envelope.RecipientGrantID) ||
		size <= 0 || limits.MaxEnvelopeBytes <= 0 || limits.MaxReservedBytes <= 0 || limits.MaxReservations <= 0 || maxRetained < 0 {
		return DeviceMailboxRecord{}, ErrDeviceEnvelopeUnavailable
	}
	if size > limits.MaxEnvelopeBytes {
		return DeviceMailboxRecord{}, ErrDeviceMailboxFull
	}
	record := DeviceMailboxRecord{
		DeviceEnvelopeAddress: envelope.DeviceEnvelopeAddress,
		SenderGrantID:         envelope.SenderGrantID, RecipientGrantID: envelope.RecipientGrantID,
		ExpiresAt: time.UnixMilli(expiryMS).UTC(), CiphertextBytes: size, CiphertextDigest: sha256.Sum256(envelope.Ciphertext),
	}
	if err := checkDeviceMailboxGrants(ctx, tx, nowMS, record); err != nil {
		return DeviceMailboxRecord{}, err
	}
	budget, charge, err := checkDeviceMailboxBrokerBudget(ctx, tx, scope,
		envelope.DeviceEnvelopeKey, limits.DeviceBrokerBudget, limits.DeviceBrokerV2Budget,
		limits.DeviceBrokerV2DecisionDigest, size)
	if err != nil {
		return DeviceMailboxRecord{}, err
	}
	existing, err := lookupDeviceEnvelope(ctx, tx, scope, DeviceEnvelopeAddress{DeviceEnvelopeKey: envelope.DeviceEnvelopeKey})
	if err == nil {
		record.Sequence = existing.Sequence
		if existing != record {
			return DeviceMailboxRecord{}, ErrDeviceEnvelopeConflict
		}
		return existing, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return DeviceMailboxRecord{}, err
	}
	wire := strings.TrimPrefix(envelope.EnvelopeID, OwnDeviceEnvelopePrefix)
	if strings.HasPrefix(wire, DeviceEnvelopeV2Prefix) {
		if err := CheckDeviceEnvelopeV2New(ctx, tx, scope, envelope.DeviceEnvelopeKey, now, envelope.ExpiresAt); err != nil {
			return DeviceMailboxRecord{}, err
		}
	}
	slot, err := deviceMailboxBrokerSlot(ctx, tx, scope, envelope.DeviceEnvelopeKey)
	if err != nil {
		return DeviceMailboxRecord{}, err
	}
	if slot != 0 {
		return DeviceMailboxRecord{}, ErrDeviceEnvelopeConflict
	}
	if checkNew != nil {
		if err := checkNew(record.SenderGrantID, record.RecipientGrantID); err != nil {
			return DeviceMailboxRecord{}, err
		}
	}

	// Keep expired or unpublished reservations charged until a reconciler can
	// establish that no broker bytes remain deliverable.
	result, err := tx.ExecContext(ctx, `
		INSERT INTO relay_device_mailbox
			(relay_id, generation_id, sender_id, sender_device_id, envelope_id, recipient_id,
			 recipient_device_id, sender_grant_id, recipient_grant_id, ciphertext_bytes, ciphertext_digest, expires_at_ms)
		SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
		WHERE (SELECT COUNT(*) FROM relay_device_mailbox WHERE relay_id = ? AND generation_id = ?) < ?
		  AND EXISTS (
		      SELECT COUNT(*) FROM relay_device_mailbox AS m
		      LEFT JOIN relay_device_mailbox_released AS d
		        USING (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
		      WHERE m.relay_id = ? AND m.generation_id = ? AND d.envelope_id IS NULL
		      HAVING COUNT(*) < ? AND COALESCE(SUM(m.ciphertext_bytes), 0) <= ?
		  )`,
		scope.RelayID, scope.GenerationID, record.SenderID, record.SenderDeviceID, record.EnvelopeID, record.RecipientID,
		record.RecipientDeviceID, record.SenderGrantID, record.RecipientGrantID, size, record.CiphertextDigest[:], expiryMS,
		scope.RelayID, scope.GenerationID, maxRetained,
		scope.RelayID, scope.GenerationID, limits.MaxReservations, limits.MaxReservedBytes-size)
	if err != nil {
		return DeviceMailboxRecord{}, err
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return DeviceMailboxRecord{}, err
	}
	if inserted != 1 {
		return DeviceMailboxRecord{}, ErrDeviceMailboxFull
	}
	if charge != 0 {
		if err := reserveDeviceMailboxBrokerSlot(ctx, tx, scope, envelope.DeviceEnvelopeKey, budget, charge); err != nil {
			return DeviceMailboxRecord{}, err
		}
	}
	return record, nil
}

// ReadDeviceEnvelope uses the caller's authenticated device address and
// current Relay scope. A reservation with sequence zero is still unpublished.
func ReadDeviceEnvelope(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	address DeviceEnvelopeAddress) (DeviceMailboxRecord, error) {
	nowMS := now.UnixMilli()
	if tx == nil || !scope.valid() || !address.valid() || nowMS <= 0 {
		return DeviceMailboxRecord{}, ErrDeviceEnvelopeUnavailable
	}
	record, err := lookupDeviceEnvelope(ctx, tx, scope, address)
	if errors.Is(err, sql.ErrNoRows) {
		return DeviceMailboxRecord{}, ErrDeviceEnvelopeUnavailable
	}
	if err != nil {
		return DeviceMailboxRecord{}, err
	}
	if err := checkDeviceMailboxGrants(ctx, tx, nowMS, record); err != nil {
		return DeviceMailboxRecord{}, err
	}
	return record, nil
}

// An empty recipient is allowed only for the authenticated sender's replay
// lookup. Reads for delivery filter both recipient IDs in the SQL predicate.
func lookupDeviceEnvelope(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	address DeviceEnvelopeAddress) (DeviceMailboxRecord, error) {
	record := DeviceMailboxRecord{DeviceEnvelopeAddress: DeviceEnvelopeAddress{DeviceEnvelopeKey: address.DeviceEnvelopeKey}}
	var digest []byte
	var expiry, sequence int64
	var validSlot bool
	err := tx.QueryRowContext(ctx, `
		SELECT recipient_id, recipient_device_id, sender_grant_id, recipient_grant_id, ciphertext_bytes,
		       ciphertext_digest, expires_at_ms, COALESCE(broker_sequence, 0),
		       CASE WHEN substr(m.envelope_id,1,12)=? OR substr(m.envelope_id,1,16)=? THEN
		                 b2.stream_id IS NOT NULL AND ciphertext_bytes <= b2.max_bytes - b2.payload_overhead_bytes
		                 AND (s2.charged_bytes IS max(ciphertext_bytes + b2.payload_overhead_bytes, b2.marker_bytes)
		                      OR (s2.charged_bytes IS NULL AND v.envelope_id IS NOT NULL
		                          AND a.envelope_id IS NOT NULL AND r.envelope_id IS NOT NULL))
		                 AND s.charged_bytes IS NULL
		            WHEN b.stream_id IS NULL THEN s.charged_bytes IS NULL
		            ELSE ciphertext_bytes <= b.max_bytes - b.payload_overhead_bytes
		                 AND (s.charged_bytes IS max(ciphertext_bytes + b.payload_overhead_bytes, b.marker_bytes)
		                      OR (s.charged_bytes IS NULL AND v.envelope_id IS NOT NULL
		                          AND a.envelope_id IS NOT NULL AND r.envelope_id IS NOT NULL))
		       END
		FROM main.relay_device_mailbox AS m
		LEFT JOIN main.relay_device_mailbox_broker_budget AS b USING (relay_id, generation_id)
		LEFT JOIN main.relay_device_mailbox_broker_budget_v2 AS b2 USING (relay_id, generation_id)
		LEFT JOIN main.relay_device_mailbox_broker_slots AS s
		   USING (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
		LEFT JOIN main.relay_device_mailbox_broker_slots_v2 AS s2
		   USING (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
		LEFT JOIN main.relay_device_mailbox_v2_retired AS v
		   USING (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
		LEFT JOIN main.relay_device_mailbox_ack AS a
		   USING (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
		LEFT JOIN main.relay_device_mailbox_released AS r
		   USING (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
		WHERE m.relay_id = ? AND m.generation_id = ? AND sender_id = ? AND sender_device_id = ? AND envelope_id = ?
		  AND (? = '' OR (recipient_id = ? AND recipient_device_id = ?))`,
		DeviceEnvelopeV2Prefix, OwnDeviceEnvelopePrefix+DeviceEnvelopeV2Prefix,
		scope.RelayID, scope.GenerationID, address.SenderID, address.SenderDeviceID, address.EnvelopeID,
		address.RecipientID, address.RecipientID, address.RecipientDeviceID).Scan(
		&record.RecipientID, &record.RecipientDeviceID, &record.SenderGrantID, &record.RecipientGrantID,
		&record.CiphertextBytes, &digest, &expiry, &sequence, &validSlot)
	if err != nil {
		return DeviceMailboxRecord{}, err
	}
	if !validSlot || !record.DeviceEnvelopeAddress.valid() || !validGrantID(record.SenderGrantID) || !validGrantID(record.RecipientGrantID) ||
		record.CiphertextBytes <= 0 || len(digest) != sha256.Size || expiry <= 0 || sequence < 0 {
		return DeviceMailboxRecord{}, ErrDeviceMailboxJournal
	}
	record.CiphertextDigest = [sha256.Size]byte(digest)
	record.ExpiresAt = time.UnixMilli(expiry).UTC()
	record.Sequence = uint64(sequence)
	return record, nil
}

func checkDeviceMailboxGrants(ctx context.Context, tx *sql.Tx, nowMS int64, record DeviceMailboxRecord) error {
	expiry := record.ExpiresAt.UnixMilli()
	if expiry <= nowMS {
		return ErrDeviceEnvelopeUnavailable
	}
	for _, basis := range [2]struct{ profile, grant string }{
		{record.SenderID, record.SenderGrantID}, {record.RecipientID, record.RecipientGrantID},
	} {
		limit, err := ActiveGrantExpiry(ctx, tx, nowMS, basis.profile, basis.grant)
		if errors.Is(err, ErrGrantNotFound) || (err == nil && expiry > limit) {
			return ErrDeviceEnvelopeUnavailable
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// DeviceEnvelopeAcknowledged checks transport settlement. It requires an
// already validated record in the caller's current generation and snapshot.
func DeviceEnvelopeAcknowledged(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, key DeviceEnvelopeKey) (bool, error) {
	var acknowledged bool
	err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM relay_device_mailbox_ack
			WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND envelope_id = ?)`,
		scope.RelayID, scope.GenerationID, key.SenderID, key.SenderDeviceID, key.EnvelopeID).Scan(&acknowledged)
	return acknowledged, err
}

// AcknowledgeDeviceEnvelope records a claim by the authenticated receiver
// that it committed the exact packet. The caller validates current authority
// and that receiver in the same immediate transaction. The row stops delivery
// but keeps the broker bytes charged until a separate deletion is reconciled.
func AcknowledgeDeviceEnvelope(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	record DeviceMailboxRecord, digest [sha256.Size]byte) error {
	if record.Sequence == 0 || record.CiphertextDigest != digest {
		return ErrDeviceEnvelopeUnavailable
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO relay_device_mailbox_ack (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (relay_id, generation_id, sender_id, sender_device_id, envelope_id) DO NOTHING`,
		scope.RelayID, scope.GenerationID, record.SenderID, record.SenderDeviceID, record.EnvelopeID)
	return err
}
