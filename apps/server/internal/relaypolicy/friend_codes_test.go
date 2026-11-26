package relaypolicy

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func newFriendCodeFixture(t *testing.T) (*sql.DB, time.Time, FriendCodeScope, FriendCodeLimits, FriendCodeIssue) {
	t.Helper()
	db, now := newGrantTestDB(t), grantTime()
	scope := FriendCodeScope{RelayID: "relay-1", GenerationID: "generation-1"}
	limits := FriendCodeLimits{MaxStoredCodes: 8, MaxUsesPerCode: 3, MaxLifetime: DefaultFriendCodeLifetime}
	issue := FriendCodeIssue{CodeID: "code-1", RecipientID: "recipient", IssuerGrantID: "recipient-grant",
		ExpiresAt: now.Add(30 * time.Minute), UseLimit: 1}
	addFriendCodeGrant(t, db, now, issue.IssuerGrantID, issue.RecipientID)
	return db, now, scope, limits, issue
}

func addFriendCodeGrant(t *testing.T, db *sql.DB, now time.Time, id, profile string) {
	t.Helper()
	issueTestGrant(t, db, now, Capacity{TotalProfiles: 8}, GrantRequest{
		ID: id, ProfileID: profile, Source: OperatorGrant, ExpiresAt: now.Add(time.Hour),
	}, nil)
}

func issueTestFriendCode(t *testing.T, db *sql.DB, scope FriendCodeScope, now time.Time,
	limits FriendCodeLimits, issue FriendCodeIssue, want error,
) string {
	t.Helper()
	var bearer string
	ctx := t.Context()
	err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		var err error
		bearer, err = IssueFriendCode(ctx, tx, scope, now, limits, issue)
		return err
	})
	if !errors.Is(err, want) || (bearer == "") != (want != nil) {
		t.Fatalf("issue code = %v, want %v", err, want)
	}
	return bearer
}

func testFriendCodeUse(now time.Time) FriendCodeUse {
	return FriendCodeUse{RequesterID: "requester", RecipientID: "recipient", RequestID: "request-1",
		CiphertextDigest: sha256.Sum256([]byte("synthetic encrypted request")), QueueExpiresAt: now.Add(15 * time.Minute)}
}

func admitTestFriendCode(t *testing.T, db *sql.DB, scope FriendCodeScope, now time.Time,
	bearer string, use FriendCodeUse, want error,
) FriendRequestAdmission {
	t.Helper()
	var admission FriendRequestAdmission
	ctx := t.Context()
	err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		var err error
		admission, err = admitFriendRequest(ctx, tx, scope, now, bearer, use)
		return err
	})
	if !errors.Is(err, want) || (want != nil && admission != (FriendRequestAdmission{})) {
		t.Fatalf("admit request = %+v, %v, want %v", admission, err, want)
	}
	return admission
}

func TestRelayFriendCodeExactAuthorityAndScope(t *testing.T) {
	db, now, scope, limits, issue := newFriendCodeFixture(t)
	addFriendCodeGrant(t, db, now, "other-grant", "other-recipient")
	bad := issue
	bad.IssuerGrantID = "other-grant"
	issueTestFriendCode(t, db, scope, now, limits, bad, ErrFriendCodeUnavailable)
	bad = issue
	bad.ExpiresAt = now.Add(time.Hour + time.Millisecond)
	issueTestFriendCode(t, db, scope, now, limits, bad, ErrFriendCodeUnavailable)
	bearer := issueTestFriendCode(t, db, scope, now, limits, issue, nil)
	issueTestFriendCode(t, db, scope, now, limits, issue, ErrFriendCodeExists)

	use := testFriendCodeUse(now)
	for _, other := range []FriendCodeScope{
		{RelayID: "relay-2", GenerationID: scope.GenerationID},
		{RelayID: scope.RelayID, GenerationID: "generation-2"},
	} {
		admitTestFriendCode(t, db, other, now, bearer, use, ErrFriendCodeUnavailable)
	}
	wrongRecipient := use
	wrongRecipient.RecipientID = "other-recipient"
	admitTestFriendCode(t, db, scope, now, bearer, wrongRecipient, ErrFriendCodeUnavailable)
	admitTestFriendCode(t, db, scope, now.Add(-time.Millisecond), bearer, use, ErrFriendCodeUnavailable)
	admitTestFriendCode(t, db, scope, now, bearer+"=", use, ErrFriendCodeUnavailable)
	got := admitTestFriendCode(t, db, scope, now, bearer, use, nil)
	if got.Duplicate || !got.ExpiresAt.Equal(use.QueueExpiresAt) {
		t.Fatalf("admission = %+v, want first use bounded by queue", got)
	}

	// A second active basis for this recipient does not replace the exact issuer.
	addFriendCodeGrant(t, db, now, "independent-grant", issue.RecipientID)
	revokeTestGrant(t, db, now.Add(time.Second), Revocation{GrantID: issue.IssuerGrantID}, nil)
	admitTestFriendCode(t, db, scope, now.Add(time.Second), bearer, use, ErrFriendCodeUnavailable)
}

func TestRelayFriendCodeDigestAndReplay(t *testing.T) {
	db, now, scope, limits, issue := newFriendCodeFixture(t)
	issue.UseLimit = 2
	bearer := issueTestFriendCode(t, db, scope, now, limits, issue, nil)
	secret, err := base64.RawURLEncoding.DecodeString(bearer)
	if err != nil || len(secret) != 32 {
		t.Fatal("issued bearer is not a 32-byte token")
	}
	wantDigest := sha256.Sum256(secret)
	var storedDigest []byte
	if err := db.QueryRowContext(t.Context(), `SELECT code_digest FROM relay_friend_codes`).Scan(&storedDigest); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(storedDigest, wantDigest[:]) {
		t.Fatal("database did not store the SHA-256 digest of the bearer")
	}
	files, err := db.QueryContext(t.Context(), "PRAGMA database_list")
	if err != nil {
		t.Fatal(err)
	}
	var filename, name string
	var sequence int
	if !files.Next() || files.Scan(&sequence, &name, &filename) != nil || name != "main" {
		files.Close()
		t.Fatal("unable to identify the SQLite database file")
	}
	if err := files.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.FromSlash(filename))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, wantDigest[:]) || bytes.Contains(data, secret) || bytes.Contains(data, []byte(bearer)) {
		t.Fatal("database contains the wrong bearer representation")
	}

	use := testFriendCodeUse(now)
	first := admitTestFriendCode(t, db, scope, now, bearer, use, nil)
	later := now.Add(time.Minute)
	retry := use
	retry.QueueExpiresAt = now.Add(20 * time.Minute)
	got := admitTestFriendCode(t, db, scope, later, bearer, retry, nil)
	if !got.Duplicate || !got.ExpiresAt.Equal(first.ExpiresAt) {
		t.Fatalf("retry = %+v, want idempotent replay bounded by first expiry", got)
	}
	changed := use
	changed.CiphertextDigest[0] ^= 1
	admitTestFriendCode(t, db, scope, later, bearer, changed, ErrFriendRequestConflict)
	otherIssue := issue
	otherIssue.CodeID = "code-2"
	otherBearer := issueTestFriendCode(t, db, scope, now, limits, otherIssue, nil)
	admitTestFriendCode(t, db, scope, later, otherBearer, use, ErrFriendRequestConflict)
	otherActor := use
	otherActor.RequesterID = "other-requester"
	if got := admitTestFriendCode(t, db, scope, later, bearer, otherActor, nil); got.Duplicate {
		t.Fatal("another actor obtained the first actor's replay result")
	}
	use.RequestID = "request-2"
	admitTestFriendCode(t, db, scope, later, bearer, use, ErrFriendCodeUnavailable)
}

func TestRelayFriendCodeExpiryAndRevocation(t *testing.T) {
	db, now, scope, limits, issue := newFriendCodeFixture(t)
	bearer := issueTestFriendCode(t, db, scope, now, limits, issue, nil)
	use := testFriendCodeUse(now)
	use.QueueExpiresAt = now.Add(2 * time.Hour)
	got := admitTestFriendCode(t, db, scope, now, bearer, use, nil)
	if !got.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("request expires at %v, want exact grant deadline", got.ExpiresAt)
	}
	admitTestFriendCode(t, db, scope, issue.ExpiresAt, bearer, use, ErrFriendCodeUnavailable)
	ctx := t.Context()
	const otherGrant = "other-recipient-grant"
	addFriendCodeGrant(t, db, now, otherGrant, issue.RecipientID)
	revoke := func(scope FriendCodeScope, recipient, grant string, wantChanged bool) error {
		return grantTxn(ctx, db, func(tx *sql.Tx) error {
			changed, err := RevokeFriendCode(ctx, tx, scope, now.Add(time.Second), recipient, grant, issue.CodeID)
			if changed != wantChanged {
				t.Errorf("revoke changed=%t, want %t (error %v)", changed, wantChanged, err)
			}
			return err
		})
	}
	if err := revoke(scope, "wrong-recipient", issue.IssuerGrantID, false); !errors.Is(err, ErrFriendCodeUnavailable) {
		t.Fatalf("wrong recipient revoke = %v", err)
	}
	if err := revoke(scope, issue.RecipientID, otherGrant, false); !errors.Is(err, ErrFriendCodeUnavailable) {
		t.Fatalf("wrong issuer grant revoke = %v", err)
	}
	wrongScope := scope
	wrongScope.GenerationID = "generation-2"
	if err := revoke(wrongScope, issue.RecipientID, issue.IssuerGrantID, false); !errors.Is(err, ErrFriendCodeUnavailable) {
		t.Fatalf("wrong generation revoke = %v", err)
	}
	if got := admitTestFriendCode(t, db, scope, now.Add(time.Second), bearer, use, nil); !got.Duplicate {
		t.Fatal("invalid revocation affected the code")
	}
	for _, wantChanged := range []bool{true, false} {
		if err := revoke(scope, issue.RecipientID, issue.IssuerGrantID, wantChanged); err != nil {
			t.Fatal(err)
		}
	}
	admitTestFriendCode(t, db, scope, now.Add(time.Second), bearer, use, ErrFriendCodeUnavailable)
	var uses int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM relay_friend_code_uses").Scan(&uses); err != nil || uses != 1 {
		t.Fatalf("revoked code retained %d use records, query error %v", uses, err)
	}
}

func TestRelayFriendCodeDefaultLifetime(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		issuer, limit, want, offset time.Duration
	}{
		{"seven days", 45 * 24 * time.Hour, 14 * 24 * time.Hour, 7 * 24 * time.Hour, 0},
		{"issuer horizon", time.Hour, 14 * 24 * time.Hour, time.Hour, 0},
		{"trusted limit", 14 * 24 * time.Hour, 20 * time.Minute, 20 * time.Minute, 0},
		{"fractional millisecond limit", time.Hour, 1500 * time.Microsecond, time.Millisecond, 900 * time.Microsecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, now, scope, limits, issue := newFriendCodeFixture(t)
			now = now.Add(tc.offset)
			ctx := t.Context()
			policy := testGrantPolicy(Capacity{TotalProfiles: 8})
			policy.Grants.MaxLifetime = 45 * 24 * time.Hour
			issue.IssuerGrantID = "default-lifetime-grant"
			if err := grantTxn(ctx, db, func(tx *sql.Tx) error {
				return IssueGrant(ctx, tx, now, policy, GrantRequest{
					ID: issue.IssuerGrantID, ProfileID: issue.RecipientID, Source: OperatorGrant,
					ExpiresAt: now.Add(tc.issuer),
				})
			}); err != nil {
				t.Fatal(err)
			}
			issue.ExpiresAt = time.Time{}
			limits.MaxLifetime = tc.limit
			bearer := issueTestFriendCode(t, db, scope, now, limits, issue, nil)
			var expiry int64
			if err := db.QueryRowContext(ctx, "SELECT expires_at_ms FROM relay_friend_codes").Scan(&expiry); err != nil {
				t.Fatal(err)
			}
			if want := now.Truncate(time.Millisecond).Add(tc.want).UnixMilli(); expiry != want {
				t.Fatalf("default code expiry = %d, want %d", expiry, want)
			}
			if tc.issuer > 30*24*time.Hour {
				use := testFriendCodeUse(now)
				use.QueueExpiresAt = now.Add(tc.issuer)
				admission := admitTestFriendCode(t, db, scope, now, bearer, use, nil)
				if !admission.ExpiresAt.Equal(now.Add(30 * 24 * time.Hour)) {
					t.Fatalf("request expiry = %v, want 30 days", admission.ExpiresAt)
				}
			}
		})
	}
}

func TestRelayFriendCodeLastUseAndQueueRollback(t *testing.T) {
	db, now, scope, limits, issue := newFriendCodeFixture(t)
	bearer := issueTestFriendCode(t, db, scope, now, limits, issue, nil)
	ctx := t.Context()
	queueFailure := errors.New("synthetic queue reservation failure")
	use := testFriendCodeUse(now)
	err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		admission, err := admitFriendRequest(ctx, tx, scope, now, bearer, use)
		if err != nil || admission.Duplicate {
			t.Fatalf("first reservation = %+v, %v", admission, err)
		}
		return queueFailure
	})
	if !errors.Is(err, queueFailure) {
		t.Fatal(err)
	}

	outcomes := make(chan error, 2)
	start := make(chan struct{})
	for index, requestID := range []string{"request-1", "request-2"} {
		candidate := use
		candidate.RequestID = requestID
		if index == 1 {
			candidate.RequesterID = "other-requester"
		}
		go func() {
			<-start
			outcomes <- grantTxn(ctx, db, func(tx *sql.Tx) error {
				admission, err := admitFriendRequest(ctx, tx, scope, now, bearer, candidate)
				if admission.Duplicate {
					return errors.New("rolled-back request was recorded as a replay")
				}
				return err
			})
		}()
	}
	close(start)
	var admitted, denied int
	for range 2 {
		switch err := <-outcomes; {
		case err == nil:
			admitted++
		case errors.Is(err, ErrFriendCodeUnavailable):
			denied++
		default:
			t.Fatalf("concurrent admission = %v", err)
		}
	}
	var uses int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM relay_friend_code_uses").Scan(&uses); err != nil || uses != 1 || admitted != 1 || denied != 1 {
		t.Fatalf("admitted %d, denied %d, persisted %d; query error %v", admitted, denied, uses, err)
	}
}
