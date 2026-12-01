package relaypolicy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"time"
)

var (
	ErrFriendCodeUnavailable = errors.New("friend request code unavailable")
	ErrFriendCodeExists      = errors.New("friend request code identifier already used")
	ErrFriendCodeCapacity    = errors.New("friend request code storage limit reached")
	ErrFriendRequestConflict = errors.New("friend request identifier already used")
)

const DefaultFriendCodeLifetime = 7 * 24 * time.Hour

// MaxFriendRequestLifetime caps the queue lifetime independently of a code's lifetime.
const MaxFriendRequestLifetime = 30 * 24 * time.Hour

// FriendCodeScope is the live Relay identity selected by the trusted server
// adapter. Restored or quarantined generations must never be passed here.
type FriendCodeScope struct {
	RelayID      string
	GenerationID string
}

func (scope FriendCodeScope) valid() bool {
	return validGrantID(scope.RelayID) && validGrantID(scope.GenerationID)
}

type FriendCodeLimits struct {
	MaxStoredCodes int
	MaxUsesPerCode int
	MaxLifetime    time.Duration
}

type FriendCodeIssue struct {
	CodeID        string
	RecipientID   string // authenticated issuer and only allowed recipient
	IssuerGrantID string // exact active backing authority
	ExpiresAt     time.Time
	UseLimit      int
}

const friendCodeIssuerQuery = grantLineageStart + `g.grant_id = :grant AND g.profile_id = :recipient` + grantLineageEnd + `
	SELECT g.expires_at_ms FROM valid_bases b JOIN relay_admission_grants g ON g.grant_id = b.base_grant_id`

type grantIdentityQuery interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// ActiveGrantExpiry rechecks a profile's exact grant lineage in the supplied
// writer snapshot. Other active grants cannot replace the requested basis.
func ActiveGrantExpiry(ctx context.Context, tx grantIdentityQuery, nowMS int64, recipientID, grantID string) (int64, error) {
	if tx == nil || nowMS <= 0 || !validGrantID(recipientID) || !validGrantID(grantID) {
		return 0, ErrInvalidGrant
	}
	var expiry int64
	err := tx.QueryRowContext(ctx, friendCodeIssuerQuery,
		sql.Named("now_ms", nowMS), sql.Named("max_depth", MaxGrantDelegationDepth),
		sql.Named("grant", grantID), sql.Named("recipient", recipientID)).Scan(&expiry)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrGrantNotFound
	}
	return expiry, err
}

func friendCodeIssuerExpiry(ctx context.Context, tx *sql.Tx, nowMS int64, recipientID, grantID string) (int64, error) {
	expiry, err := ActiveGrantExpiry(ctx, tx, nowMS, recipientID, grantID)
	if errors.Is(err, ErrGrantNotFound) {
		return 0, ErrFriendCodeUnavailable
	}
	return expiry, err
}

// IssueFriendCode creates a new bearer in a single writer transaction.
// Return it to the caller only after durable commit.
func IssueFriendCode(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time, limits FriendCodeLimits, issue FriendCodeIssue) (string, error) {
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return "", err
	}
	defer clear(secret[:])
	if _, err := RecordFriendCode(ctx, tx, scope, now, limits, issue, sha256.Sum256(secret[:])); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(secret[:]), nil
}

// RecordFriendCode records the digest of a freshly generated secret supplied
// by the trusted server adapter. An authority transition must supply the same
// digest and issue time during planning and commit. An issue ID cannot mint a
// second code or recover a previously issued bearer.
func RecordFriendCode(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	limits FriendCodeLimits, issue FriendCodeIssue, digest [32]byte) (time.Time, error) {
	nowMS := now.UnixMilli()
	expiry := issue.ExpiresAt.UnixMilli()
	if tx == nil || digest == [32]byte{} || !scope.valid() || nowMS <= 0 ||
		!validGrantID(issue.CodeID) || !validGrantID(issue.RecipientID) || !validGrantID(issue.IssuerGrantID) ||
		limits.MaxLifetime.Milliseconds() <= 0 ||
		limits.MaxStoredCodes <= 0 || issue.UseLimit <= 0 || issue.UseLimit > limits.MaxUsesPerCode {
		return time.Time{}, ErrFriendCodeUnavailable
	}
	issuerExpiry, err := friendCodeIssuerExpiry(ctx, tx, nowMS, issue.RecipientID, issue.IssuerGrantID)
	if err != nil {
		return time.Time{}, err
	}
	if issue.ExpiresAt.IsZero() {
		expiry = min(issuerExpiry, now.Truncate(time.Millisecond).Add(min(DefaultFriendCodeLifetime, limits.MaxLifetime)).UnixMilli())
	}
	if expiry <= nowMS || expiry-nowMS > limits.MaxLifetime.Milliseconds() || expiry > issuerExpiry {
		return time.Time{}, ErrFriendCodeUnavailable
	}

	var alreadyUsed bool
	var stored int
	err = tx.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM relay_friend_codes WHERE relay_id = ? AND generation_id = ? AND code_id = ?),
		       (SELECT COUNT(*) FROM relay_friend_codes)`,
		scope.RelayID, scope.GenerationID, issue.CodeID).Scan(&alreadyUsed, &stored)
	if err != nil {
		return time.Time{}, err
	}
	if alreadyUsed {
		return time.Time{}, ErrFriendCodeExists
	}
	if stored >= limits.MaxStoredCodes {
		return time.Time{}, ErrFriendCodeCapacity
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO relay_friend_codes (relay_id, generation_id, code_id, code_digest, recipient_id, issuer_grant_id,
			issued_at_ms, expires_at_ms, use_limit) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		scope.RelayID, scope.GenerationID, issue.CodeID, digest[:], issue.RecipientID, issue.IssuerGrantID,
		nowMS, expiry, issue.UseLimit)
	if err != nil {
		return time.Time{}, err
	}
	return time.UnixMilli(expiry), nil
}

type liveFriendCode struct {
	CodeID, GrantID                     string
	IssuedMS, ExpiresMS, GrantExpiresMS int64
	UseLimit                            int
}

func resolveFriendCode(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, nowMS int64,
	bearer, recipientID string) (liveFriendCode, error) {
	var code liveFriendCode
	if tx == nil || !scope.valid() || nowMS <= 0 || !validGrantID(recipientID) || len(bearer) != 43 {
		return code, ErrFriendCodeUnavailable
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(bearer)
	if err != nil || len(decoded) != 32 {
		return code, ErrFriendCodeUnavailable
	}
	digest := sha256.Sum256(decoded)
	clear(decoded)
	err = tx.QueryRowContext(ctx, `
		SELECT code_id, issuer_grant_id, issued_at_ms, expires_at_ms, use_limit FROM relay_friend_codes
		WHERE relay_id = ? AND generation_id = ? AND recipient_id = ? AND code_digest = ?
		  AND issued_at_ms <= ? AND expires_at_ms > ? AND revoked_at_ms IS NULL`,
		scope.RelayID, scope.GenerationID, recipientID, digest[:], nowMS, nowMS).
		Scan(&code.CodeID, &code.GrantID, &code.IssuedMS, &code.ExpiresMS, &code.UseLimit)
	if errors.Is(err, sql.ErrNoRows) {
		return liveFriendCode{}, ErrFriendCodeUnavailable
	}
	if err != nil {
		return liveFriendCode{}, err
	}
	code.GrantExpiresMS, err = friendCodeIssuerExpiry(ctx, tx, nowMS, recipientID, code.GrantID)
	if err != nil {
		return liveFriendCode{}, err
	}
	return code, nil
}

type FriendCodeUse struct {
	RequesterID         string // authenticated by the isolated request endpoint
	RequesterDeviceID   string
	RequesterGrantID    string
	RequirePreKeyClaim  bool
	RecipientRosterHead string
	RecipientID         string
	RecipientDeviceID   string
	RequestID           string
	CiphertextDigest    [32]byte
	QueueExpiresAt      time.Time // trusted queue horizon capped by verified signed validity
}

type FriendRequestAdmission struct {
	ExpiresAt time.Time
	Duplicate bool
}

// admitFriendRequest consumes only an exact request use. The surrounding
// transaction must also reserve the corresponding request queue entry. This
// admission provides no conversation, membership or general Relay grant.
// Duplicate only identifies a previously reserved request and must not create
// another reservation or enqueue another copy.
func admitFriendRequest(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time, bearer string, use FriendCodeUse) (FriendRequestAdmission, error) {
	return admitFriendRequestChecked(ctx, tx, scope, now, bearer, use, nil)
}

func admitFriendRequestChecked(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time, bearer string,
	use FriendCodeUse, checkNew CheckNewGrantWork) (FriendRequestAdmission, error) {
	nowMS := now.UnixMilli()
	queueExpiry := use.QueueExpiresAt.UnixMilli()
	if queueExpiry <= nowMS ||
		!validGrantID(use.RequesterID) || use.RequesterID == use.RecipientID || !validGrantID(use.RequestID) {
		return FriendRequestAdmission{}, ErrFriendCodeUnavailable
	}
	code, err := resolveFriendCode(ctx, tx, scope, nowMS, bearer, use.RecipientID)
	if err != nil {
		return FriendRequestAdmission{}, err
	}

	var priorCodeID string
	var priorDigest []byte
	var priorExpiry int64
	err = tx.QueryRowContext(ctx, `
		SELECT code_id, ciphertext_digest, expires_at_ms FROM relay_friend_code_uses
		WHERE relay_id = ? AND generation_id = ? AND requester_id = ? AND request_id = ?`,
		scope.RelayID, scope.GenerationID, use.RequesterID, use.RequestID).Scan(&priorCodeID, &priorDigest, &priorExpiry)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return FriendRequestAdmission{}, err
	}
	if err := verifyFriendRequestClaim(ctx, tx, scope, nowMS, code, use, err == nil); err != nil {
		return FriendRequestAdmission{}, err
	}
	if err == nil {
		if priorCodeID != code.CodeID || !bytes.Equal(priorDigest, use.CiphertextDigest[:]) {
			return FriendRequestAdmission{}, ErrFriendRequestConflict
		}
		if priorExpiry <= nowMS {
			return FriendRequestAdmission{}, ErrFriendCodeUnavailable
		}
		return FriendRequestAdmission{ExpiresAt: time.UnixMilli(priorExpiry), Duplicate: true}, nil
	}
	if checkNew != nil {
		if err := checkNew(use.RequesterGrantID, code.GrantID); err != nil {
			return FriendRequestAdmission{}, err
		}
	}

	expiry := min(queueExpiry, code.GrantExpiresMS, now.Add(MaxFriendRequestLifetime).UnixMilli())
	result, err := tx.ExecContext(ctx, `
		INSERT INTO relay_friend_code_uses (relay_id, generation_id, code_id, requester_id, request_id,
			ciphertext_digest, expires_at_ms)
		SELECT c.relay_id, c.generation_id, c.code_id, ?, ?, ?, ?
		FROM relay_friend_codes c WHERE c.relay_id = ? AND c.generation_id = ? AND c.code_id = ?
			AND (SELECT COUNT(*) FROM relay_friend_code_uses u
				WHERE u.relay_id = c.relay_id AND u.generation_id = c.generation_id AND u.code_id = c.code_id) < c.use_limit`,
		use.RequesterID, use.RequestID, use.CiphertextDigest[:], expiry, scope.RelayID, scope.GenerationID, code.CodeID)
	if err != nil {
		return FriendRequestAdmission{}, err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return FriendRequestAdmission{}, err
	}
	if count != 1 {
		return FriendRequestAdmission{}, ErrFriendCodeUnavailable
	}
	return FriendRequestAdmission{ExpiresAt: time.UnixMilli(expiry)}, nil
}

// A code with a reserved pair can only fund the matching request and device.
// Prior exact deliveries can be retried after prekey expiry while the code,
// roster and queue permit it. A new reservation requires a live prekey claim.
func verifyFriendRequestClaim(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, nowMS int64,
	code liveFriendCode, use FriendCodeUse, duplicate bool) error {
	var present bool
	err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM pragma_table_list
			WHERE schema='main' AND name=? AND type='table' AND strict=1)`, SignalPreKeyClaimTable).Scan(&present)
	if err != nil {
		return err
	}
	if !present {
		if use.RequirePreKeyClaim {
			return ErrFriendCodeUnavailable
		}
		return nil
	}
	var claimed, bound, alternateCode bool
	err = tx.QueryRowContext(ctx, `
		WITH claims AS (
			SELECT requester_id, requester_device_id, requester_grant_id, request_id, recipient_id,
			       recipient_device_id, ec_prekey_id
			FROM main.relay_signal_prekey_claims
			WHERE relay_id=:relay AND generation_id=:generation AND code_id=:code
		), matching AS (
			SELECT * FROM claims WHERE requester_id=:requester AND requester_device_id=:device
				AND requester_grant_id=:grant AND request_id=:request AND recipient_id=:recipient
				AND (:recipient_device='' OR recipient_device_id=:recipient_device)
		)
		SELECT EXISTS (SELECT 1 FROM claims), EXISTS (
			SELECT 1 FROM matching m
			JOIN main.relay_signal_prekey_publications p ON p.relay_id=:relay AND p.generation_id=:generation
				AND p.profile_id=m.recipient_id AND p.device_id=m.recipient_device_id AND p.ec_prekey_id=m.ec_prekey_id
			WHERE p.grant_id=:issuer AND p.roster_head=:head AND (:duplicate OR p.expires_at_ms>:now)
		), EXISTS (
			SELECT 1 FROM main.relay_signal_prekey_claims
			WHERE relay_id=:relay AND generation_id=:generation AND requester_id=:requester
				AND request_id=:request AND code_id<>:code)`,
		sql.Named("relay", scope.RelayID), sql.Named("generation", scope.GenerationID),
		sql.Named("code", code.CodeID), sql.Named("requester", use.RequesterID), sql.Named("device", use.RequesterDeviceID),
		sql.Named("grant", use.RequesterGrantID), sql.Named("request", use.RequestID), sql.Named("recipient", use.RecipientID),
		sql.Named("recipient_device", use.RecipientDeviceID),
		sql.Named("issuer", code.GrantID), sql.Named("head", use.RecipientRosterHead),
		sql.Named("duplicate", duplicate), sql.Named("now", nowMS)).Scan(&claimed, &bound, &alternateCode)
	if err != nil {
		return err
	}
	if alternateCode || (!claimed && use.RequirePreKeyClaim) || (claimed && !bound) {
		return ErrFriendCodeUnavailable
	}
	return nil
}

// RevokeFriendCode closes admissions through the exact issuer grant. It keeps
// the record and its uses so published requests can finish independently.
// The result reports whether this transaction changed the revocation state.
func RevokeFriendCode(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	recipientID, grantID, codeID string) (bool, error) {
	nowMS := now.UnixMilli()
	if tx == nil || !scope.valid() || nowMS <= 0 || !validGrantID(codeID) {
		return false, ErrFriendCodeUnavailable
	}
	if _, err := friendCodeIssuerExpiry(ctx, tx, nowMS, recipientID, grantID); err != nil {
		return false, err
	}
	var revokedAt sql.NullInt64
	err := tx.QueryRowContext(ctx, `
		SELECT revoked_at_ms FROM relay_friend_codes
		WHERE relay_id = ? AND generation_id = ? AND code_id = ?
		  AND recipient_id = ? AND issuer_grant_id = ? AND issued_at_ms <= ?`,
		scope.RelayID, scope.GenerationID, codeID, recipientID, grantID, nowMS).Scan(&revokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrFriendCodeUnavailable
	}
	if err != nil {
		return false, err
	}
	if revokedAt.Valid {
		if revokedAt.Int64 > nowMS {
			return false, ErrFriendCodeUnavailable
		}
		return false, nil
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE relay_friend_codes SET revoked_at_ms = ?
		WHERE relay_id = ? AND generation_id = ? AND code_id = ? AND revoked_at_ms IS NULL`,
		nowMS, scope.RelayID, scope.GenerationID, codeID)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	if err == nil && count != 1 {
		return false, ErrFriendCodeUnavailable
	}
	return err == nil, err
}
