package relaypolicy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"
)

const AttachmentTable = "relay_attachments"

var (
	ErrAttachmentUnavailable = errors.New("relay attachment unavailable")
	ErrAttachmentConflict    = errors.New("relay attachment identifier already used")
	ErrAttachmentFull        = errors.New("relay attachment reservation limit reached")
	ErrAttachmentJournal     = errors.New("relay attachment journal is inconsistent")
)

type AttachmentState int

const (
	AttachmentReserved AttachmentState = iota + 1
	AttachmentPublished
	AttachmentDeleting
	AttachmentReleased
)

type AttachmentRequest struct {
	RequestID        [32]byte
	Address          DeviceEnvelopeAddress
	SenderGrantID    string
	RecipientGrantID string
	RouteRevision    int64
	ExpiresAt        time.Time
	CiphertextBytes  int64
	CiphertextDigest [sha256.Size]byte
}

type AttachmentReservation struct {
	Scope   FriendCodeScope
	ID      [32]byte
	Request AttachmentRequest
	State   AttachmentState
}

type AttachmentLimits struct {
	MaxAttachmentBytes      int64
	MaxReservedBytes        int64
	MaxReservations         int64
	MaxRetainedReservations int64
	MaxSenderReservedBytes  int64
	MaxSenderReservations   int64
	MaxSenderRetained       int64
	MaxTTL                  time.Duration
}

// AttachmentCleanupCursor is a maintenance scan position, ordered by expiry
// and object ID. The zero value starts a new pass.
type AttachmentCleanupCursor struct {
	ExpiresAtMS int64
	ID          [32]byte
}

func (request AttachmentRequest) valid() bool {
	return request.RequestID != ([32]byte{}) && request.Address.valid() &&
		validGrantID(request.SenderGrantID) && validGrantID(request.RecipientGrantID) &&
		request.RouteRevision > 0 && request.ExpiresAt.UnixMilli() > 0 && request.CiphertextBytes > 0
}

func (limits AttachmentLimits) Valid() bool {
	return limits.MaxAttachmentBytes > 0 && limits.MaxReservedBytes > 0 && limits.MaxReservations > 0 &&
		limits.MaxRetainedReservations >= limits.MaxReservations && limits.MaxSenderReservedBytes > 0 &&
		limits.MaxSenderReservedBytes <= limits.MaxReservedBytes && limits.MaxSenderReservations > 0 &&
		limits.MaxSenderReservations <= limits.MaxReservations && limits.MaxSenderRetained >= limits.MaxSenderReservations &&
		limits.MaxSenderRetained <= limits.MaxRetainedReservations && limits.MaxTTL.Milliseconds() >= 1
}

// ReserveAttachment uses an immediate writer. The caller verifies the exact
// current route, authenticated sender device and roster in that transaction.
// The candidate object ID is server-generated. A lost acknowledgement retry
// supplies the same request, even if its new candidate ID differs.
func ReserveAttachment(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	limits AttachmentLimits, candidateID [32]byte, request AttachmentRequest) (AttachmentReservation, error) {
	return ReserveAttachmentChecked(ctx, tx, scope, now, limits, candidateID, request, nil)
}

func ReserveAttachmentChecked(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	limits AttachmentLimits, candidateID [32]byte, request AttachmentRequest, checkNew CheckNewGrantWork) (AttachmentReservation, error) {
	nowMS := now.UnixMilli()
	if candidateID == ([32]byte{}) || !request.valid() || nowMS <= 0 || !limits.Valid() {
		return AttachmentReservation{}, ErrAttachmentUnavailable
	}
	if err := checkAttachmentScope(ctx, tx, scope); err != nil {
		return AttachmentReservation{}, err
	}
	expiryMS := request.ExpiresAt.UnixMilli()
	request.ExpiresAt = time.UnixMilli(expiryMS).UTC()
	address := request.Address
	existing, err := scanAttachment(scope, tx.QueryRowContext(ctx, attachmentSelect+`
		AND sender_id = ? AND sender_device_id = ? AND request_id = ?`,
		scope.RelayID, scope.GenerationID, address.SenderID, address.SenderDeviceID, request.RequestID[:]))
	if err == nil {
		if existing.Request != request {
			return AttachmentReservation{}, ErrAttachmentConflict
		}
		if existing.State == AttachmentReserved || existing.State == AttachmentPublished {
			if err := checkAttachmentGrants(ctx, tx, nowMS, request); err != nil {
				return AttachmentReservation{}, err
			}
		}
		return existing, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return AttachmentReservation{}, err
	}
	if expiryMS <= nowMS || expiryMS-nowMS > limits.MaxTTL.Milliseconds() {
		return AttachmentReservation{}, ErrAttachmentUnavailable
	}
	if err := checkAttachmentGrants(ctx, tx, nowMS, request); err != nil {
		return AttachmentReservation{}, err
	}
	if checkNew != nil {
		if err := checkNew(request.SenderGrantID, request.RecipientGrantID); err != nil {
			return AttachmentReservation{}, err
		}
	}
	if request.CiphertextBytes > limits.MaxAttachmentBytes || request.CiphertextBytes > limits.MaxSenderReservedBytes {
		return AttachmentReservation{}, ErrAttachmentFull
	}
	if _, err := loadAttachmentRow(ctx, tx, scope, candidateID); err == nil {
		return AttachmentReservation{}, ErrAttachmentConflict
	} else if !errors.Is(err, sql.ErrNoRows) {
		return AttachmentReservation{}, err
	}
	result, err := tx.ExecContext(ctx, `
		INSERT INTO main.relay_attachments
		    (relay_id, generation_id, object_id, request_id, sender_id, sender_device_id, envelope_id,
		     recipient_id, recipient_device_id, sender_grant_id, recipient_grant_id, route_revision,
		     ciphertext_bytes, ciphertext_digest, expires_at_ms, state)
		SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
		WHERE EXISTS (
		    SELECT COUNT(*) FROM main.relay_attachments WHERE relay_id = ? AND generation_id = ?
		    HAVING COUNT(*) < ?
		       AND COUNT(*) FILTER (WHERE state != ?) < ?
		       AND COALESCE(SUM(ciphertext_bytes) FILTER (WHERE state != ?), 0) <= ?
		) AND EXISTS (
		    SELECT COUNT(*) FROM main.relay_attachments WHERE relay_id = ? AND generation_id = ? AND sender_id = ?
		    HAVING COUNT(*) < ?
		       AND COUNT(*) FILTER (WHERE state != ?) < ?
		       AND COALESCE(SUM(ciphertext_bytes) FILTER (WHERE state != ?), 0) <= ?
		)`, scope.RelayID, scope.GenerationID, candidateID[:], request.RequestID[:], address.SenderID, address.SenderDeviceID,
		address.EnvelopeID, address.RecipientID, address.RecipientDeviceID, request.SenderGrantID, request.RecipientGrantID,
		request.RouteRevision, request.CiphertextBytes, request.CiphertextDigest[:], expiryMS, AttachmentReserved,
		scope.RelayID, scope.GenerationID, limits.MaxRetainedReservations, AttachmentReleased, limits.MaxReservations,
		AttachmentReleased, limits.MaxReservedBytes-request.CiphertextBytes,
		scope.RelayID, scope.GenerationID, address.SenderID, limits.MaxSenderRetained, AttachmentReleased,
		limits.MaxSenderReservations, AttachmentReleased, limits.MaxSenderReservedBytes-request.CiphertextBytes)
	if err != nil {
		return AttachmentReservation{}, err
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return AttachmentReservation{}, err
	}
	if inserted != 1 {
		return AttachmentReservation{}, ErrAttachmentFull
	}
	return AttachmentReservation{Scope: scope, ID: candidateID, Request: request, State: AttachmentReserved}, nil
}

// LoadAttachment is private metadata lookup for the trusted adapter. It
// grants neither audience access nor permission to initiate file effects.
func LoadAttachment(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, id [32]byte) (AttachmentReservation, error) {
	if id == ([32]byte{}) {
		return AttachmentReservation{}, ErrAttachmentUnavailable
	}
	if err := checkAttachmentScope(ctx, tx, scope); err != nil {
		return AttachmentReservation{}, err
	}
	row, err := loadAttachmentRow(ctx, tx, scope, id)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrAttachmentUnavailable
	}
	return row, err
}

// ExpiredAttachments only selects candidates. The caller still fences the
// object and rechecks eligibility before starting a filesystem effect.
func ExpiredAttachments(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	after AttachmentCleanupCursor, batch int) ([]AttachmentCleanupCursor, error) {
	if batch < 1 || batch > 64 || now.UnixMilli() <= 0 || after.ExpiresAtMS < 0 ||
		(after.ExpiresAtMS == 0) != (after.ID == [32]byte{}) {
		return nil, ErrAttachmentUnavailable
	}
	if err := checkAttachmentScope(ctx, tx, scope); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT expires_at_ms, object_id FROM main.relay_attachments
		WHERE relay_id = ? AND generation_id = ? AND state != 4 AND expires_at_ms <= ?
		AND (expires_at_ms, object_id) > (?, ?)
		ORDER BY expires_at_ms, object_id LIMIT ?`, scope.RelayID, scope.GenerationID, now.UnixMilli(),
		after.ExpiresAtMS, after.ID[:], batch)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	candidates := make([]AttachmentCleanupCursor, 0, batch)
	for rows.Next() {
		var candidate AttachmentCleanupCursor
		var id []byte
		if err := rows.Scan(&candidate.ExpiresAtMS, &id); err != nil {
			return nil, err
		}
		if len(id) != len(candidate.ID) {
			return nil, ErrAttachmentJournal
		}
		copy(candidate.ID[:], id)
		if candidate.ExpiresAtMS <= 0 || candidate.ID == [32]byte{} {
			return nil, ErrAttachmentJournal
		}
		candidates = append(candidates, candidate)
	}
	return candidates, rows.Err()
}

// PublishAttachment makes only verified durable bytes visible. The caller
// rechecks the exact current route, session and roster in this writer.
func PublishAttachment(ctx context.Context, tx *sql.Tx, now time.Time, expected AttachmentReservation) (AttachmentReservation, error) {
	row, err := currentLiveAttachment(ctx, tx, now, expected)
	if err != nil || row.State == AttachmentPublished {
		return row, err
	}
	return changeAttachmentState(ctx, tx, row, AttachmentPublished)
}

// BeginAttachmentCleanup stops publication and delivery before touching disk.
// The trusted caller separately proves eligibility (e.g. expiry and absence
// of references) and excludes any in-flight writer of this object.
func BeginAttachmentCleanup(ctx context.Context, tx *sql.Tx, expected AttachmentReservation) (AttachmentReservation, error) {
	row, err := currentAttachment(ctx, tx, expected)
	if err != nil || row.State >= AttachmentDeleting {
		return row, err
	}
	return changeAttachmentState(ctx, tx, row, AttachmentDeleting)
}

// CompleteAttachmentCleanup releases capacity only after the trusted adapter
// confirms durable file absence. Retain the request ID until generation reset.
func CompleteAttachmentCleanup(ctx context.Context, tx *sql.Tx, expected AttachmentReservation) (AttachmentReservation, error) {
	row, err := currentAttachment(ctx, tx, expected)
	if err != nil || row.State == AttachmentReleased {
		return row, err
	}
	if row.State != AttachmentDeleting {
		return AttachmentReservation{}, ErrAttachmentUnavailable
	}
	return changeAttachmentState(ctx, tx, row, AttachmentReleased)
}

func currentLiveAttachment(ctx context.Context, tx *sql.Tx, now time.Time, expected AttachmentReservation) (AttachmentReservation, error) {
	row, err := currentAttachment(ctx, tx, expected)
	if err != nil {
		return AttachmentReservation{}, err
	}
	if row.State >= AttachmentDeleting {
		return AttachmentReservation{}, ErrAttachmentUnavailable
	}
	if err := checkAttachmentGrants(ctx, tx, now.UnixMilli(), row.Request); err != nil {
		return AttachmentReservation{}, err
	}
	return row, nil
}

func currentAttachment(ctx context.Context, tx *sql.Tx, expected AttachmentReservation) (AttachmentReservation, error) {
	row, err := LoadAttachment(ctx, tx, expected.Scope, expected.ID)
	if err != nil {
		return AttachmentReservation{}, err
	}
	expected.Request.ExpiresAt = time.UnixMilli(expected.Request.ExpiresAt.UnixMilli()).UTC()
	if row.Request != expected.Request {
		return AttachmentReservation{}, ErrAttachmentConflict
	}
	return row, nil
}

func changeAttachmentState(ctx context.Context, tx *sql.Tx, row AttachmentReservation, next AttachmentState) (AttachmentReservation, error) {
	result, err := tx.ExecContext(ctx, `UPDATE main.relay_attachments SET state = ?
		WHERE relay_id = ? AND generation_id = ? AND object_id = ? AND state = ?`,
		next, row.Scope.RelayID, row.Scope.GenerationID, row.ID[:], row.State)
	if err != nil {
		return AttachmentReservation{}, err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return AttachmentReservation{}, err
	}
	if changed != 1 {
		return AttachmentReservation{}, ErrAttachmentJournal
	}
	row.State = next
	return row, nil
}

func checkAttachmentScope(ctx context.Context, tx *sql.Tx, scope FriendCodeScope) error {
	if tx == nil || !scope.valid() {
		return ErrAttachmentUnavailable
	}
	var current bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM main.relay_server_authority
		WHERE id = 1 AND relay_id = ? AND generation_id = ?)`, scope.RelayID, scope.GenerationID).Scan(&current)
	if err == nil && !current {
		err = ErrAttachmentUnavailable
	}
	return err
}

func checkAttachmentGrants(ctx context.Context, tx *sql.Tx, nowMS int64, request AttachmentRequest) error {
	expiryMS := request.ExpiresAt.UnixMilli()
	if nowMS <= 0 || expiryMS <= nowMS {
		return ErrAttachmentUnavailable
	}
	for _, grant := range [2]struct{ profile, id string }{
		{request.Address.SenderID, request.SenderGrantID},
		{request.Address.RecipientID, request.RecipientGrantID},
	} {
		limit, err := ActiveGrantExpiry(ctx, tx, nowMS, grant.profile, grant.id)
		if errors.Is(err, ErrGrantNotFound) || (err == nil && expiryMS > limit) {
			return ErrAttachmentUnavailable
		}
		if err != nil {
			return err
		}
	}
	return nil
}

const attachmentSelect = `SELECT object_id, request_id, sender_id, sender_device_id, envelope_id, recipient_id,
	recipient_device_id, sender_grant_id, recipient_grant_id, route_revision, ciphertext_bytes, ciphertext_digest,
	expires_at_ms, state FROM main.relay_attachments WHERE relay_id = ? AND generation_id = ?`

func loadAttachmentRow(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, id [32]byte) (AttachmentReservation, error) {
	return scanAttachment(scope, tx.QueryRowContext(ctx, attachmentSelect+" AND object_id = ?", scope.RelayID, scope.GenerationID, id[:]))
}

func scanAttachment(scope FriendCodeScope, source *sql.Row) (AttachmentReservation, error) {
	row := AttachmentReservation{Scope: scope}
	request, address := &row.Request, &row.Request.Address
	var id, token, digest []byte
	var expiryMS int64
	if err := source.Scan(&id, &token, &address.SenderID, &address.SenderDeviceID, &address.EnvelopeID,
		&address.RecipientID, &address.RecipientDeviceID, &request.SenderGrantID, &request.RecipientGrantID,
		&request.RouteRevision, &request.CiphertextBytes, &digest, &expiryMS, &row.State); err != nil {
		return AttachmentReservation{}, err
	}
	if len(id) != len(row.ID) || len(token) != len(request.RequestID) || len(digest) != len(request.CiphertextDigest) ||
		row.State < AttachmentReserved || row.State > AttachmentReleased {
		return AttachmentReservation{}, ErrAttachmentJournal
	}
	copy(row.ID[:], id)
	copy(request.RequestID[:], token)
	copy(request.CiphertextDigest[:], digest)
	request.ExpiresAt = time.UnixMilli(expiryMS).UTC()
	if row.ID == ([32]byte{}) || !request.valid() {
		return AttachmentReservation{}, ErrAttachmentJournal
	}
	return row, nil
}
