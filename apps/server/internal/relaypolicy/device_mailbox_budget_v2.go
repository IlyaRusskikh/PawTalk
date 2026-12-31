package relaypolicy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

// DeviceMailboxBudgetSplitApproval is the exact result of a Host-authorized
// capacity transition. The caller must authenticate its digest and execute the
// transition through the current Host authority writer; this package only
// validates and commits the SQLite half. No production caller exists yet.
type DeviceMailboxBudgetSplitApproval struct {
	PreviousV1                   DeviceMailboxBrokerBudget
	NextV1                       DeviceMailboxBrokerBudget
	V2                           DeviceMailboxBrokerBudget
	MailboxBytes                 int64
	QueueMaxReservations         int64
	QueueMaxRetainedReservations int64
	QueueMaxReservedBytes        int64
	FirstContactBytes            int64
	TotalStoreBytes              int64
	AuthorityEvidenceBytes       int64
	DecisionDigest               string
}

func DeviceMailboxBudgetSplitDigest(scope FriendCodeScope, approved DeviceMailboxBudgetSplitApproval) (string, error) {
	if !scope.valid() || !approved.PreviousV1.valid(scope) || !approved.NextV1.valid(scope) ||
		approved.NextV1 != approved.PreviousV1 ||
		!approved.V2.validV2(scope) || approved.QueueMaxReservations <= 0 ||
		approved.QueueMaxRetainedReservations < approved.QueueMaxReservations ||
		approved.QueueMaxReservedBytes <= 0 || approved.FirstContactBytes <= 0 ||
		approved.MailboxBytes <= 0 || approved.NextV1.MaxBytes > approved.MailboxBytes ||
		approved.V2.MaxBytes != approved.MailboxBytes-approved.NextV1.MaxBytes ||
		approved.TotalStoreBytes <= approved.MailboxBytes ||
		approved.AuthorityEvidenceBytes < 0 || approved.AuthorityEvidenceBytes > 1<<53-1 ||
		approved.FirstContactBytes != approved.TotalStoreBytes-approved.MailboxBytes ||
		approved.V2.MaxRecords > approved.QueueMaxRetainedReservations ||
		approved.NextV1.MaxRecords > approved.QueueMaxRetainedReservations-approved.V2.MaxRecords {
		return "", ErrDeviceEnvelopeUnavailable
	}
	fields := []string{"pawtalk-relay-v2-budget-policy-v2", scope.RelayID, scope.GenerationID}
	for _, budget := range []DeviceMailboxBrokerBudget{approved.PreviousV1, approved.NextV1, approved.V2} {
		fields = append(fields, budget.StreamID, strconv.FormatInt(budget.MaxRecords, 10),
			strconv.FormatInt(budget.MaxBytes, 10), strconv.FormatInt(budget.PayloadOverheadBytes, 10),
			strconv.FormatInt(budget.MarkerBytes, 10))
	}
	for _, value := range []int64{approved.MailboxBytes, approved.QueueMaxReservations,
		approved.QueueMaxRetainedReservations, approved.QueueMaxReservedBytes,
		approved.FirstContactBytes, approved.TotalStoreBytes, approved.AuthorityEvidenceBytes} {
		fields = append(fields, strconv.FormatInt(value, 10))
	}
	digest := sha256.Sum256([]byte(strings.Join(fields, "\x00")))
	return hex.EncodeToString(digest[:]), nil
}

func (budget DeviceMailboxBrokerBudget) validV2(scope FriendCodeScope) bool {
	name, err := DeviceMailboxBrokerStreamV2ID(scope)
	return err == nil && budget.StreamID == name && budget.MaxRecords > 0 && budget.MaxBytes > 0 &&
		budget.PayloadOverheadBytes > 0 && budget.PayloadOverheadBytes < budget.MaxBytes &&
		budget.MarkerBytes > 0 && budget.MarkerBytes <= budget.MaxBytes
}

func loadDeviceMailboxBrokerBudgetV2(ctx context.Context, tx *sql.Tx, scope FriendCodeScope) (DeviceMailboxBrokerBudget, string, bool, error) {
	var budget DeviceMailboxBrokerBudget
	var digest string
	err := tx.QueryRowContext(ctx, `SELECT stream_id, max_records, max_bytes, payload_overhead_bytes, marker_bytes, host_decision_digest
		FROM main.relay_device_mailbox_broker_budget_v2 WHERE relay_id=? AND generation_id=?`,
		scope.RelayID, scope.GenerationID).Scan(&budget.StreamID, &budget.MaxRecords, &budget.MaxBytes,
		&budget.PayloadOverheadBytes, &budget.MarkerBytes, &digest)
	if errors.Is(err, sql.ErrNoRows) {
		return budget, "", false, nil
	}
	if err == nil && (!budget.validV2(scope) || !validDeviceMailboxDecisionDigest(digest)) {
		err = ErrDeviceMailboxJournal
	}
	return budget, digest, err == nil, err
}

func validDeviceMailboxDecisionDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32 && hex.EncodeToString(decoded) == value
}

func requireDeviceMailboxV2BudgetSchema(ctx context.Context, tx *sql.Tx) error {
	if tx == nil {
		return ErrUnsupportedSchema
	}
	for _, table := range []string{"relay_device_mailbox_broker_budget_v2", "relay_device_mailbox_broker_slots_v2"} {
		var kind string
		var strict bool
		if err := tx.QueryRowContext(ctx, `SELECT type,strict FROM pragma_table_list
			WHERE schema='main' AND name=?`, table).Scan(&kind, &strict); err != nil || kind != "table" || !strict {
			return ErrUnsupportedSchema
		}
	}
	return nil
}

// InstallHostQualifiedDeviceMailboxBudgetSplit is the schema-5 half of a
// stopped, authenticated Host transition from the F6 schema. The caller must
// also raise the independent Host protocol floor to 7 before Relay resumes.
func InstallHostQualifiedDeviceMailboxBudgetSplit(ctx context.Context, tx *sql.Tx,
	scope FriendCodeScope, approved DeviceMailboxBudgetSplitApproval) error {
	if tx == nil {
		return ErrUnsupportedSchema
	}
	var version int
	if err := tx.QueryRowContext(ctx, `SELECT version FROM main.relay_policy_schema WHERE id=1`).Scan(&version); err != nil || version != 4 {
		return ErrUnsupportedSchema
	}
	if err := requireFriendDecisionSuccessorPreKeySchema(ctx, tx); err != nil {
		return err
	}
	if err := MigrateDeviceMailboxBrokerBudgetSplit(ctx, tx, scope, approved); err != nil {
		return err
	}
	if err := InstallFriendDecisionEventFenceSchema(ctx, tx); err != nil {
		return err
	}
	if err := InstallFriendDecisionRosterPinsSchema(ctx, tx); err != nil {
		return err
	}
	if err := InstallFriendDecisionLineageSchema(ctx, tx); err != nil {
		return err
	}
	if err := InstallFriendDecisionEvidenceBudget(ctx, tx, scope, approved); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.relay_policy_schema SET version=5 WHERE id=1 AND version=4`)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errors.Join(ErrUnsupportedSchema, err)
	}
	return nil
}

// InspectDeviceMailboxBrokerBudgetV2 validates the pinned policy and all
// separately charged v2 slots. A missing row never authorizes v2 admission.
func InspectDeviceMailboxBrokerBudgetV2(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	budget DeviceMailboxBrokerBudget, digest string) (bool, error) {
	if tx == nil || !budget.validV2(scope) || !validDeviceMailboxDecisionDigest(digest) {
		return false, ErrDeviceEnvelopeUnavailable
	}
	pinned, storedDigest, found, err := loadDeviceMailboxBrokerBudgetV2(ctx, tx, scope)
	if err != nil {
		return false, err
	}
	if !found {
		var occupied bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM main.relay_device_mailbox_broker_slots_v2
			WHERE relay_id=? AND generation_id=?)`, scope.RelayID, scope.GenerationID).Scan(&occupied)
		if err == nil && occupied {
			err = ErrDeviceMailboxJournal
		}
		return false, err
	}
	if pinned != budget || storedDigest != digest {
		return false, ErrDeviceMailboxJournal
	}
	return true, verifyDeviceMailboxBrokerReservationsV2(ctx, tx, scope, pinned)
}

// MigrateDeviceMailboxBrokerBudgetSplit must be called only inside a Host F
// transition with an authenticated exact approval. The caller also proves the
// physical two-stream split and overall logical queue limit before opening v2.
// Failure leaves both old policy rows and all reservations untouched when the
// transaction is rolled back.
func MigrateDeviceMailboxBrokerBudgetSplit(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	approved DeviceMailboxBudgetSplitApproval) error {
	digest, digestErr := DeviceMailboxBudgetSplitDigest(scope, approved)
	// An existing generation keeps its exact physical v1 JetStream limits. A
	// smaller SQL budget would diverge from the stream on the next startup.
	// The added v2 store must be separately approved in TotalStoreBytes.
	if tx == nil || digestErr != nil || approved.DecisionDigest != digest {
		return ErrDeviceEnvelopeUnavailable
	}
	if approved.NextV1 != approved.PreviousV1 {
		return ErrDeviceMailboxJournal
	}
	current, found, err := loadDeviceMailboxBrokerBudget(ctx, tx, scope)
	if err != nil || !found || current != approved.PreviousV1 {
		return errors.Join(ErrDeviceMailboxJournal, err)
	}
	if _, _, exists, err := loadDeviceMailboxBrokerBudgetV2(ctx, tx, scope); err != nil || exists {
		return errors.Join(ErrDeviceMailboxJournal, err)
	}
	var orphanedV2 bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM main.relay_device_mailbox_broker_slots_v2
		WHERE relay_id=? AND generation_id=?)`, scope.RelayID, scope.GenerationID).Scan(&orphanedV2); err != nil || orphanedV2 {
		return errors.Join(ErrDeviceMailboxJournal, err)
	}
	// Production v2 has never opened before this Host transition. Reject any
	// legacy reservation whose ID could otherwise be reclassified as v2.
	var ambiguous bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM main.relay_device_mailbox
		WHERE relay_id=? AND generation_id=? AND
		(substr(envelope_id,1,12)=? OR substr(envelope_id,1,16)=?)) OR
		EXISTS (SELECT 1 FROM main.relay_device_mailbox_broker_slots
		WHERE relay_id=? AND generation_id=? AND
		(substr(envelope_id,1,12)=? OR substr(envelope_id,1,16)=?))`,
		scope.RelayID, scope.GenerationID, DeviceEnvelopeV2Prefix, OwnDeviceEnvelopePrefix+DeviceEnvelopeV2Prefix,
		scope.RelayID, scope.GenerationID, DeviceEnvelopeV2Prefix, OwnDeviceEnvelopePrefix+DeviceEnvelopeV2Prefix).Scan(&ambiguous)
	if err != nil || ambiguous {
		return errors.Join(ErrDeviceMailboxJournal, err)
	}
	if err := verifyDeviceMailboxBrokerReservations(ctx, tx, scope, approved.NextV1); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.relay_device_mailbox_broker_budget SET
		max_records=?, max_bytes=?, payload_overhead_bytes=?, marker_bytes=?
		WHERE relay_id=? AND generation_id=? AND stream_id=? AND max_records=? AND max_bytes=?
		AND payload_overhead_bytes=? AND marker_bytes=?`,
		approved.NextV1.MaxRecords, approved.NextV1.MaxBytes, approved.NextV1.PayloadOverheadBytes,
		approved.NextV1.MarkerBytes, scope.RelayID, scope.GenerationID, current.StreamID,
		current.MaxRecords, current.MaxBytes, current.PayloadOverheadBytes, current.MarkerBytes)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errors.Join(ErrDeviceMailboxJournal, err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO main.relay_device_mailbox_broker_budget_v2
		(relay_id,generation_id,stream_id,max_records,max_bytes,payload_overhead_bytes,marker_bytes,host_decision_digest)
		VALUES (?,?,?,?,?,?,?,?)`, scope.RelayID, scope.GenerationID, approved.V2.StreamID,
		approved.V2.MaxRecords, approved.V2.MaxBytes, approved.V2.PayloadOverheadBytes,
		approved.V2.MarkerBytes, approved.DecisionDigest)
	return err
}

func verifyDeviceMailboxBrokerReservationsV2(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	budget DeviceMailboxBrokerBudget) error {
	var invalid bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM main.relay_device_mailbox AS m
		LEFT JOIN main.relay_device_mailbox_broker_slots_v2 AS s
		 USING (relay_id,generation_id,sender_id,sender_device_id,envelope_id)
		LEFT JOIN main.relay_device_mailbox_v2_retired AS v
		 USING (relay_id,generation_id,sender_id,sender_device_id,envelope_id)
		LEFT JOIN main.relay_device_mailbox_ack AS a
		 USING (relay_id,generation_id,sender_id,sender_device_id,envelope_id)
		LEFT JOIN main.relay_device_mailbox_released AS r
		 USING (relay_id,generation_id,sender_id,sender_device_id,envelope_id)
		WHERE m.relay_id=? AND m.generation_id=?
		 AND (substr(m.envelope_id,1,12)=? OR substr(m.envelope_id,1,16)=?)
		 AND (m.ciphertext_bytes > ? OR
		      (s.charged_bytes IS NOT max(m.ciphertext_bytes + ?, ?)
		       AND NOT (s.charged_bytes IS NULL AND v.envelope_id IS NOT NULL
		                AND a.envelope_id IS NOT NULL AND r.envelope_id IS NOT NULL)))
	) OR EXISTS (
		SELECT COUNT(*) FROM main.relay_device_mailbox_broker_slots_v2
		WHERE relay_id=? AND generation_id=?
		HAVING COUNT(*) > ? OR COALESCE(SUM(charged_bytes),0) > ? OR MIN(charged_bytes) < ?
	) OR EXISTS (
		SELECT 1 FROM main.relay_device_mailbox_broker_slots_v2 AS s
		WHERE s.relay_id=? AND s.generation_id=?
		AND NOT (substr(s.envelope_id,1,12)=? OR substr(s.envelope_id,1,16)=?)
	) OR EXISTS (
		SELECT 1 FROM main.relay_device_mailbox_broker_slots AS s
		WHERE s.relay_id=? AND s.generation_id=?
		AND (substr(s.envelope_id,1,12)=? OR substr(s.envelope_id,1,16)=?)
	)`, scope.RelayID, scope.GenerationID, DeviceEnvelopeV2Prefix, OwnDeviceEnvelopePrefix+DeviceEnvelopeV2Prefix,
		budget.MaxBytes-budget.PayloadOverheadBytes, budget.PayloadOverheadBytes, budget.MarkerBytes,
		scope.RelayID, scope.GenerationID, budget.MaxRecords, budget.MaxBytes, budget.MarkerBytes,
		scope.RelayID, scope.GenerationID, DeviceEnvelopeV2Prefix, OwnDeviceEnvelopePrefix+DeviceEnvelopeV2Prefix,
		scope.RelayID, scope.GenerationID, DeviceEnvelopeV2Prefix, OwnDeviceEnvelopePrefix+DeviceEnvelopeV2Prefix).Scan(&invalid)
	if err == nil && invalid {
		return ErrDeviceMailboxJournal
	}
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT envelope_id FROM main.relay_device_mailbox_broker_slots_v2
		WHERE relay_id=? AND generation_id=?`, scope.RelayID, scope.GenerationID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if _, ok := ParseDeviceEnvelopeV2ID(strings.TrimPrefix(id, OwnDeviceEnvelopePrefix)); !ok {
			return ErrDeviceMailboxJournal
		}
	}
	return rows.Err()
}
