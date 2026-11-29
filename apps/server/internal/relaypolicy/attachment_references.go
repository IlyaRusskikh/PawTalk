package relaypolicy

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"time"
)

const (
	DeviceAttachmentTable = "relay_device_mailbox_attachments"
	maxDeviceAttachments  = 32
	attachmentIDBytes     = 32
)

// BindDeviceAttachments records the exact ordered attachment manifest in the
// writer transaction that reserves the envelope. The caller supplies the
// validated record and current route from the same transaction, with fresh set
// only when creating the envelope. Missing manifests represent text-only
// envelopes, including records from before attachment support.
func BindDeviceAttachments(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	envelope DeviceMailboxRecord, routeRevision int64, fresh bool, ids [][32]byte) error {
	if tx == nil || !scope.valid() || !validAttachmentEnvelope(envelope, routeRevision, now) ||
		len(ids) > maxDeviceAttachments || (fresh && envelope.Sequence != 0) {
		return ErrAttachmentUnavailable
	}
	var manifest []byte
	if len(ids) != 0 {
		seen := make(map[[32]byte]struct{}, len(ids))
		manifest = make([]byte, 0, len(ids)*attachmentIDBytes)
		for _, id := range ids {
			if _, exists := seen[id]; exists || id == ([32]byte{}) {
				return ErrAttachmentUnavailable
			}
			seen[id] = struct{}{}
			manifest = append(manifest, id[:]...)
		}
	}
	stored, storedRevision, err := readDeviceAttachmentManifest(ctx, tx, scope, envelope.DeviceEnvelopeKey)
	if err != nil {
		return err
	}
	if !fresh {
		if !bytes.Equal(stored, manifest) || (len(stored) != 0 && storedRevision != routeRevision) {
			return ErrAttachmentConflict
		}
		return nil
	}
	if len(stored) != 0 {
		return ErrAttachmentConflict
	}
	if len(manifest) == 0 {
		return nil
	}
	for _, id := range ids {
		if _, err := liveDeviceAttachment(ctx, tx, scope, now, envelope, routeRevision, id); err != nil {
			return err
		}
	}
	// The new manifest table is additive. Old databases may already contain
	// usable attachment objects but no manifests.
	present, err := deviceAttachmentManifestTable(ctx, tx)
	if err != nil {
		return err
	}
	if !present {
		if err := EnsureSchema(ctx, tx); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO main.relay_device_mailbox_attachments
		(relay_id, generation_id, sender_id, sender_device_id, envelope_id, route_revision, object_ids)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, scope.RelayID, scope.GenerationID, envelope.SenderID, envelope.SenderDeviceID,
		envelope.EnvelopeID, routeRevision, manifest)
	return err
}

// ReadDeviceAttachment authorizes an exact object within a published
// envelope's immutable manifest. The caller has already resolved the recipient
// session, the live envelope and the current route in this transaction.
func ReadDeviceAttachment(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	envelope DeviceMailboxRecord, routeRevision int64, id [32]byte) (AttachmentReservation, error) {
	if tx == nil || !scope.valid() || id == ([32]byte{}) || envelope.Sequence == 0 ||
		!validAttachmentEnvelope(envelope, routeRevision, now) {
		return AttachmentReservation{}, ErrAttachmentUnavailable
	}
	manifest, storedRevision, err := readDeviceAttachmentManifest(ctx, tx, scope, envelope.DeviceEnvelopeKey)
	if err != nil {
		return AttachmentReservation{}, err
	}
	if storedRevision != routeRevision {
		return AttachmentReservation{}, ErrAttachmentUnavailable
	}
	for offset := 0; offset < len(manifest); offset += attachmentIDBytes {
		if bytes.Equal(manifest[offset:offset+attachmentIDBytes], id[:]) {
			return liveDeviceAttachment(ctx, tx, scope, now, envelope, routeRevision, id)
		}
	}
	return AttachmentReservation{}, ErrAttachmentUnavailable
}

func validAttachmentEnvelope(envelope DeviceMailboxRecord, routeRevision int64, now time.Time) bool {
	return envelope.DeviceEnvelopeAddress.valid() && validGrantID(envelope.SenderGrantID) &&
		validGrantID(envelope.RecipientGrantID) && routeRevision > 0 &&
		now.UnixMilli() > 0 && envelope.ExpiresAt.UnixMilli() > now.UnixMilli()
}

func liveDeviceAttachment(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	envelope DeviceMailboxRecord, routeRevision int64, id [32]byte) (AttachmentReservation, error) {
	object, err := LoadAttachment(ctx, tx, scope, id)
	if err != nil {
		return AttachmentReservation{}, err
	}
	request := object.Request
	if object.State != AttachmentPublished || request.Address != envelope.DeviceEnvelopeAddress ||
		request.SenderGrantID != envelope.SenderGrantID || request.RecipientGrantID != envelope.RecipientGrantID ||
		request.RouteRevision != routeRevision || request.ExpiresAt.Before(envelope.ExpiresAt) {
		return AttachmentReservation{}, ErrAttachmentUnavailable
	}
	if err := checkAttachmentGrants(ctx, tx, now.UnixMilli(), request); err != nil {
		return AttachmentReservation{}, err
	}
	return object, nil
}

func readDeviceAttachmentManifest(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	key DeviceEnvelopeKey) ([]byte, int64, error) {
	present, err := deviceAttachmentManifestTable(ctx, tx)
	if err != nil || !present {
		return nil, 0, err
	}
	var encoded []byte
	var routeRevision int64
	err = tx.QueryRowContext(ctx, `SELECT object_ids, route_revision FROM main.relay_device_mailbox_attachments
		WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND envelope_id = ?`,
		scope.RelayID, scope.GenerationID, key.SenderID, key.SenderDeviceID, key.EnvelopeID).Scan(&encoded, &routeRevision)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	if routeRevision <= 0 || len(encoded) == 0 || len(encoded) > maxDeviceAttachments*attachmentIDBytes ||
		len(encoded)%attachmentIDBytes != 0 {
		return nil, 0, ErrAttachmentJournal
	}
	seen := make(map[[32]byte]struct{}, len(encoded)/attachmentIDBytes)
	for offset := 0; offset < len(encoded); offset += attachmentIDBytes {
		id := [32]byte(encoded[offset : offset+attachmentIDBytes])
		if _, exists := seen[id]; exists || id == ([32]byte{}) {
			return nil, 0, ErrAttachmentJournal
		}
		seen[id] = struct{}{}
	}
	return encoded, routeRevision, nil
}

func deviceAttachmentManifestTable(ctx context.Context, tx *sql.Tx) (bool, error) {
	var kind string
	var strict bool
	err := tx.QueryRowContext(ctx, `SELECT type, strict FROM pragma_table_list
		WHERE schema = 'main' AND name = ? COLLATE NOCASE`, DeviceAttachmentTable).Scan(&kind, &strict)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if kind != "table" || !strict {
		return false, ErrAttachmentJournal
	}
	return true, nil
}
