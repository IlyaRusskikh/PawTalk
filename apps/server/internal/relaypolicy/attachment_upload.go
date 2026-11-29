package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const AttachmentUploadTable = "relay_attachment_upload_progress"

// AttachmentUploadOffset reads the committed ciphertext prefix. Route and
// device authorization belong to the caller's current writer transaction.
// A published object without a progress row was uploaded as a whole.
func AttachmentUploadOffset(ctx context.Context, tx *sql.Tx, now time.Time, record AttachmentReservation) (int64, error) {
	row, err := currentLiveAttachment(ctx, tx, now, record)
	if err != nil {
		return 0, err
	}
	offset, _, err := readAttachmentUploadOffset(ctx, tx, row)
	if err != nil {
		return 0, err
	}
	if row.State == AttachmentPublished {
		if offset != 0 && offset != row.Request.CiphertextBytes {
			return 0, ErrAttachmentJournal
		}
		return row.Request.CiphertextBytes, nil
	}
	return offset, nil
}

// AdvanceAttachmentUpload records bytes the caller has already synced while
// fencing file effects for this object. The caller rechecks the live route
// and uses an immediate writer transaction. A failed commit leaves the old
// offset authoritative, regardless of any additional staging bytes.
func AdvanceAttachmentUpload(ctx context.Context, tx *sql.Tx, now time.Time, record AttachmentReservation, from, to int64) error {
	row, err := currentLiveAttachment(ctx, tx, now, record)
	if err != nil {
		return err
	}
	if row.State != AttachmentReserved || from < 0 || to <= from || to > row.Request.CiphertextBytes {
		return ErrAttachmentUnavailable
	}
	offset, tablePresent, err := readAttachmentUploadOffset(ctx, tx, row)
	if err != nil {
		return err
	}
	if offset != from {
		return ErrAttachmentConflict
	}
	if !tablePresent {
		if err := EnsureSchema(ctx, tx); err != nil {
			return err
		}
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO main.relay_attachment_upload_progress
		(relay_id, generation_id, object_id, committed_bytes) VALUES (?, ?, ?, ?)
		ON CONFLICT (relay_id, generation_id, object_id) DO UPDATE SET committed_bytes = excluded.committed_bytes
		WHERE committed_bytes = ?`, row.Scope.RelayID, row.Scope.GenerationID, row.ID[:], to, from)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return ErrAttachmentConflict
	}
	return nil
}

func readAttachmentUploadOffset(ctx context.Context, tx *sql.Tx, record AttachmentReservation) (int64, bool, error) {
	var kind string
	var strict bool
	err := tx.QueryRowContext(ctx, `SELECT type, strict FROM pragma_table_list
		WHERE schema = 'main' AND name = ? COLLATE NOCASE`, AttachmentUploadTable).Scan(&kind, &strict)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if kind != "table" || !strict {
		return 0, false, ErrAttachmentJournal
	}
	var offset int64
	err = tx.QueryRowContext(ctx, `SELECT committed_bytes FROM main.relay_attachment_upload_progress
		WHERE relay_id = ? AND generation_id = ? AND object_id = ?`,
		record.Scope.RelayID, record.Scope.GenerationID, record.ID[:]).Scan(&offset)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, true, nil
	}
	if err != nil {
		return 0, true, err
	}
	if offset <= 0 || offset > record.Request.CiphertextBytes {
		return 0, true, ErrAttachmentJournal
	}
	return offset, true, nil
}
