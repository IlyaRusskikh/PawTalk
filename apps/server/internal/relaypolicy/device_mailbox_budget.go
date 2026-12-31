package relaypolicy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
)

// DeviceMailboxBrokerBudget is the validated storage policy for a private
// stream. Byte bounds include the broker's encoded record overhead.
type DeviceMailboxBrokerBudget struct {
	StreamID             string
	MaxRecords           int64
	MaxBytes             int64
	PayloadOverheadBytes int64
	MarkerBytes          int64
}

func DeviceMailboxBrokerStreamID(scope FriendCodeScope) (string, error) {
	if !scope.valid() {
		return "", ErrDeviceEnvelopeUnavailable
	}
	digest := sha256.Sum256([]byte("pawtalk-mailbox-stream\x00" + scope.RelayID + "\x00" + scope.GenerationID))
	return "PAWTALK_MAILBOX_" + hex.EncodeToString(digest[:]), nil
}

// DeviceMailboxBrokerStreamV2ID is a separate, generation-scoped physical
// stream. The v1 stream cannot enable deletion after DenyDelete was pinned.
func DeviceMailboxBrokerStreamV2ID(scope FriendCodeScope) (string, error) {
	if !scope.valid() {
		return "", ErrDeviceEnvelopeUnavailable
	}
	digest := sha256.Sum256([]byte("pawtalk-mailbox-v2-stream\x00" + scope.RelayID + "\x00" + scope.GenerationID))
	return "PAWTALK_MAILBOX_V2_" + hex.EncodeToString(digest[:]), nil
}

func (budget DeviceMailboxBrokerBudget) valid(scope FriendCodeScope) bool {
	name, err := DeviceMailboxBrokerStreamID(scope)
	return err == nil && budget.StreamID == name && budget.MaxRecords > 0 && budget.MaxBytes > 0 &&
		budget.PayloadOverheadBytes > 0 && budget.PayloadOverheadBytes < budget.MaxBytes &&
		budget.MarkerBytes > 0 && budget.MarkerBytes <= budget.MaxBytes
}

// InspectDeviceMailboxBrokerBudget reports whether the exact policy is pinned.
// A generation with an unbudgeted mailbox cannot be provisioned as new.
func InspectDeviceMailboxBrokerBudget(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, budget DeviceMailboxBrokerBudget) (bool, error) {
	if tx == nil || !budget.valid(scope) {
		return false, ErrDeviceEnvelopeUnavailable
	}
	pinned, found, err := loadDeviceMailboxBrokerBudget(ctx, tx, scope)
	if err != nil {
		return false, err
	}
	if found {
		if pinned != budget {
			return false, ErrDeviceMailboxJournal
		}
		return true, verifyDeviceMailboxBrokerReservations(ctx, tx, scope, pinned)
	}
	var occupied bool
	err = tx.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM main.relay_device_mailbox WHERE relay_id = ? AND generation_id = ?)
		    OR EXISTS (SELECT 1 FROM main.relay_device_mailbox_broker_slots WHERE relay_id = ? AND generation_id = ?)
		    OR EXISTS (SELECT 1 FROM main.relay_device_mailbox_released WHERE relay_id = ? AND generation_id = ?)`,
		scope.RelayID, scope.GenerationID, scope.RelayID, scope.GenerationID, scope.RelayID, scope.GenerationID).Scan(&occupied)
	if err == nil && occupied {
		err = ErrDeviceMailboxJournal
	}
	return false, err
}

// ProvisionDeviceMailboxBrokerBudget pins a stream policy before submissions.
// The caller owns an immediate transaction and must authorize this exact
// generation. It must verify an empty, newly authorized stream before first
// provisioning and verify the pinned stream and policy on subsequent startup.
func ProvisionDeviceMailboxBrokerBudget(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, budget DeviceMailboxBrokerBudget) error {
	pinned, err := InspectDeviceMailboxBrokerBudget(ctx, tx, scope, budget)
	if err != nil || pinned {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO main.relay_device_mailbox_broker_budget
		    (relay_id, generation_id, stream_id, max_records, max_bytes, payload_overhead_bytes, marker_bytes)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		scope.RelayID, scope.GenerationID, budget.StreamID, budget.MaxRecords, budget.MaxBytes,
		budget.PayloadOverheadBytes, budget.MarkerBytes)
	return err
}

func verifyDeviceMailboxBrokerReservations(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, budget DeviceMailboxBrokerBudget) error {
	var invalid bool
	err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM main.relay_device_mailbox AS m
			LEFT JOIN main.relay_device_mailbox_broker_slots AS s
			   USING (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
			LEFT JOIN main.relay_device_mailbox_v2_retired AS v
			   USING (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
			LEFT JOIN main.relay_device_mailbox_ack AS a
			   USING (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
			LEFT JOIN main.relay_device_mailbox_released AS r
			   USING (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
			WHERE m.relay_id = ? AND m.generation_id = ?
			  AND (NOT EXISTS (SELECT 1 FROM main.relay_device_mailbox_broker_budget_v2 b2
			      WHERE b2.relay_id=m.relay_id AND b2.generation_id=m.generation_id)
			      OR NOT (substr(m.envelope_id,1,12)=? OR substr(m.envelope_id,1,16)=?))
			  AND (m.ciphertext_bytes > ? OR
			       (s.charged_bytes IS NOT max(m.ciphertext_bytes + ?, ?)
			        AND NOT (s.charged_bytes IS NULL AND v.envelope_id IS NOT NULL
			                 AND a.envelope_id IS NOT NULL AND r.envelope_id IS NOT NULL)))
		) OR EXISTS (
			SELECT COUNT(*) FROM main.relay_device_mailbox_broker_slots
			 WHERE relay_id = ? AND generation_id = ?
			HAVING COUNT(*) > ? OR COALESCE(SUM(charged_bytes), 0) > ? OR MIN(charged_bytes) < ?
		) OR EXISTS (
			SELECT 1 FROM main.relay_device_mailbox_broker_slots s
			JOIN main.relay_device_mailbox_broker_budget_v2 b2 USING (relay_id,generation_id)
			WHERE s.relay_id=? AND s.generation_id=?
			  AND (substr(s.envelope_id,1,12)=? OR substr(s.envelope_id,1,16)=?)
		)`, scope.RelayID, scope.GenerationID,
		DeviceEnvelopeV2Prefix, OwnDeviceEnvelopePrefix+DeviceEnvelopeV2Prefix,
		budget.MaxBytes-budget.PayloadOverheadBytes,
		budget.PayloadOverheadBytes, budget.MarkerBytes,
		scope.RelayID, scope.GenerationID, budget.MaxRecords, budget.MaxBytes, budget.MarkerBytes,
		scope.RelayID, scope.GenerationID, DeviceEnvelopeV2Prefix,
		OwnDeviceEnvelopePrefix+DeviceEnvelopeV2Prefix).Scan(&invalid)
	if err == nil && invalid {
		return ErrDeviceMailboxJournal
	}
	return err
}

func loadDeviceMailboxBrokerBudget(ctx context.Context, tx *sql.Tx, scope FriendCodeScope) (DeviceMailboxBrokerBudget, bool, error) {
	var budget DeviceMailboxBrokerBudget
	err := tx.QueryRowContext(ctx, `
		SELECT stream_id, max_records, max_bytes, payload_overhead_bytes, marker_bytes
		  FROM main.relay_device_mailbox_broker_budget WHERE relay_id = ? AND generation_id = ?`,
		scope.RelayID, scope.GenerationID).
		Scan(&budget.StreamID, &budget.MaxRecords, &budget.MaxBytes, &budget.PayloadOverheadBytes, &budget.MarkerBytes)
	if errors.Is(err, sql.ErrNoRows) {
		return budget, false, nil
	}
	if err == nil && !budget.valid(scope) {
		err = ErrDeviceMailboxJournal
	}
	return budget, err == nil, err
}

func checkDeviceMailboxBrokerBudget(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	key DeviceEnvelopeKey, configured, configuredV2 *DeviceMailboxBrokerBudget,
	v2DecisionDigest string, size int64) (DeviceMailboxBrokerBudget, int64, error) {
	wire := strings.TrimPrefix(key.EnvelopeID, OwnDeviceEnvelopePrefix)
	if strings.HasPrefix(wire, DeviceEnvelopeV2Prefix) {
		if _, ok := ParseDeviceEnvelopeV2ID(wire); !ok || configuredV2 == nil ||
			!configuredV2.validV2(scope) || !validDeviceMailboxDecisionDigest(v2DecisionDigest) {
			return DeviceMailboxBrokerBudget{}, 0, ErrDeviceEnvelopeUnavailable
		}
		pinned, storedDigest, found, err := loadDeviceMailboxBrokerBudgetV2(ctx, tx, scope)
		if err != nil {
			return pinned, 0, err
		}
		if !found || pinned != *configuredV2 || storedDigest != v2DecisionDigest {
			return pinned, 0, ErrDeviceMailboxJournal
		}
		if size > pinned.MaxBytes-pinned.PayloadOverheadBytes {
			return pinned, 0, ErrDeviceMailboxFull
		}
		return pinned, max(size+pinned.PayloadOverheadBytes, pinned.MarkerBytes), nil
	}
	if configured != nil && !configured.valid(scope) {
		return DeviceMailboxBrokerBudget{}, 0, ErrDeviceEnvelopeUnavailable
	}
	pinned, found, err := loadDeviceMailboxBrokerBudget(ctx, tx, scope)
	if err != nil {
		return pinned, 0, err
	}
	if !found && configured == nil {
		var orphaned bool
		err := tx.QueryRowContext(ctx, `
			SELECT EXISTS (SELECT 1 FROM main.relay_device_mailbox_broker_slots
			 WHERE relay_id = ? AND generation_id = ?)`, scope.RelayID, scope.GenerationID).Scan(&orphaned)
		if err == nil && orphaned {
			err = ErrDeviceMailboxJournal
		}
		return pinned, 0, err
	}
	if !found || configured == nil || pinned != *configured {
		return pinned, 0, ErrDeviceMailboxJournal
	}
	if size > pinned.MaxBytes-pinned.PayloadOverheadBytes {
		return pinned, 0, ErrDeviceMailboxFull
	}
	return pinned, max(size+pinned.PayloadOverheadBytes, pinned.MarkerBytes), nil
}

func deviceMailboxBrokerSlot(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, key DeviceEnvelopeKey) (int64, error) {
	var charge int64
	table := "relay_device_mailbox_broker_slots"
	if _, v2 := ParseDeviceEnvelopeV2ID(strings.TrimPrefix(key.EnvelopeID, OwnDeviceEnvelopePrefix)); v2 {
		table = "relay_device_mailbox_broker_slots_v2"
	}
	err := tx.QueryRowContext(ctx, `
		SELECT charged_bytes FROM main.`+table+`
		 WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND envelope_id = ?`,
		scope.RelayID, scope.GenerationID, key.SenderID, key.SenderDeviceID, key.EnvelopeID).Scan(&charge)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return charge, err
}

func reserveDeviceMailboxBrokerSlot(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, key DeviceEnvelopeKey,
	budget DeviceMailboxBrokerBudget, charge int64) error {
	table := "relay_device_mailbox_broker_slots"
	if _, v2 := ParseDeviceEnvelopeV2ID(strings.TrimPrefix(key.EnvelopeID, OwnDeviceEnvelopePrefix)); v2 {
		if !budget.validV2(scope) {
			return ErrDeviceMailboxJournal
		}
		table = "relay_device_mailbox_broker_slots_v2"
	}
	result, err := tx.ExecContext(ctx, `
		INSERT INTO main.`+table+`
		   (relay_id, generation_id, sender_id, sender_device_id, envelope_id, charged_bytes)
		SELECT ?, ?, ?, ?, ?, ?
		 WHERE EXISTS (
		    SELECT COUNT(*) FROM main.`+table+` WHERE relay_id = ? AND generation_id = ?
		    HAVING COUNT(*) < ? AND COALESCE(SUM(charged_bytes), 0) <= ?
		 )`, scope.RelayID, scope.GenerationID, key.SenderID, key.SenderDeviceID, key.EnvelopeID, charge,
		scope.RelayID, scope.GenerationID, budget.MaxRecords, budget.MaxBytes-charge)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count != 1 {
		return ErrDeviceMailboxFull
	}
	return err
}
