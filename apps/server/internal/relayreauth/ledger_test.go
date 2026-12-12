package relayreauth

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	_ "modernc.org/sqlite"
)

func testTerms(id string) Terms {
	terms := Terms{
		RelayID: h('a'), GenerationID: h('b'), OperationID: id,
		FirstProfile: h('7'), FirstDevice: h('9'), SecondProfile: h('8'), SecondDevice: h('a'),
		PredecessorDigest: h('c'), PredecessorFence: 5,
		FirstRevision: 7, SecondRevision: 9,
		FirstGrant: h('1'), SecondGrant: h('2'), FirstRoster: h('3'), SecondRoster: h('4'),
		Scope: "direct-text", PolicyDigest: h('5'), Challenge: h('6'),
		ChallengeExpiresAtMS: 1000, LeaseExpiresAtMS: 2000,
	}
	terms.TermsDigest, _ = OfferDigest(terms)
	return terms
}

func TestOfferDigestCrossLanguageVector(t *testing.T) {
	terms := testTerms(h('1'))
	const expected = "244ba371dc17d6b30437544a47e098efa1ecca8bca21b682012e81db2f53682d"
	if terms.TermsDigest != expected || !terms.valid() {
		t.Fatalf("canonical offer mismatch: %q", terms.TermsDigest)
	}
	for _, mutate := range []func(*Terms){
		func(t *Terms) { t.Scope = "all-messages" },
		func(t *Terms) { t.FirstDevice = "not-a-device-id" },
		func(t *Terms) { t.FirstRevision = maxSafeJSONInteger + 1 },
		func(t *Terms) { t.ChallengeExpiresAtMS = maxSafeJSONInteger + 1 },
		func(t *Terms) { t.PolicyDigest = h('f') },
	} {
		changed := terms
		mutate(&changed)
		if changed.valid() {
			t.Fatalf("changed offer retained authority: %+v", changed)
		}
	}
}

func h(c byte) string {
	b := make([]byte, 64)
	for i := range b {
		b[i] = c
	}
	return string(b)
}

func setup(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+t.TempDir()+"/reauth.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(Schema); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE active_consent (digest TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO active_consent VALUES ('old')`); err != nil {
		t.Fatal(err)
	}
	return db
}

func capture(t *testing.T, db *sql.DB, terms Terms) {
	t.Helper()
	p := Predecessor{
		RelayID: terms.RelayID, GenerationID: terms.GenerationID,
		FirstProfile: terms.FirstProfile, FirstDevice: terms.FirstDevice,
		SecondProfile: terms.SecondProfile, SecondDevice: terms.SecondDevice,
		ConsentDigest: terms.PredecessorDigest, ConsentFence: terms.PredecessorFence,
		OfferDigest: h('f'), FirstRevision: terms.FirstRevision, SecondRevision: terms.SecondRevision,
		FirstGrant: h('1'), SecondGrant: h('2'), FirstRoster: h('3'), SecondRoster: h('4'),
		ExpiresAtMS: 800,
	}
	inTx(t, db, func(tx *sql.Tx) error {
		return CapturePredecessor(context.Background(), tx, p, 700, 2,
			func(ctx context.Context, tx *sql.Tx, p Predecessor) error { return nil })
	})
}

func inTx(t *testing.T, db *sql.DB, f func(*sql.Tx) error) {
	t.Helper()
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := f(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func validate(ctx context.Context, tx *sql.Tx, _ Terms) error {
	var digest string
	if err := tx.QueryRowContext(ctx, `SELECT digest FROM active_consent`).Scan(&digest); err != nil {
		return err
	}
	if digest != "old" {
		return ErrDenied
	}
	return nil
}

func install(ctx context.Context, tx *sql.Tx, _ Terms) (string, error) {
	_, err := tx.ExecContext(ctx, `UPDATE active_consent SET digest='new'`)
	return h('e'), err
}

func TestTwoVotesAndTransactionalRollback(t *testing.T) {
	db := setup(t)
	ctx := context.Background()
	terms := testTerms(h('1'))
	capture(t, db, terms)
	inTx(t, db, func(tx *sql.Tx) error { _, err := Create(ctx, tx, terms, 900, 2, validate); return err })
	inTx(t, db, func(tx *sql.Tx) error {
		s, err := Vote(ctx, tx, terms, terms.SecondProfile, terms.SecondDevice, 900, validate, install)
		if err != nil {
			return err
		}
		if s.Confirmations != 2 || s.Status != "pending" {
			t.Fatalf("first vote: %+v", s)
		}
		return nil
	})
	// An uncommitted second vote and permission write roll back together.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Vote(ctx, tx, terms, terms.FirstProfile, terms.FirstDevice, 900, validate, install); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	inTx(t, db, func(tx *sql.Tx) error {
		s, err := Load(ctx, tx, terms)
		if err != nil {
			return err
		}
		if s.Confirmations != 2 || s.Status != "pending" {
			t.Fatalf("after rollback: %+v", s)
		}
		var digest string
		if err := tx.QueryRow(`SELECT digest FROM active_consent`).Scan(&digest); err != nil {
			return err
		}
		if digest != "old" {
			t.Fatalf("permission escaped rollback: %s", digest)
		}
		return nil
	})
	inTx(t, db, func(tx *sql.Tx) error {
		s, err := Vote(ctx, tx, terms, terms.FirstProfile, terms.FirstDevice, 900, validate, install)
		if err != nil {
			return err
		}
		if s.Confirmations != 3 || s.Status != "committed" || s.CommittedDigest != h('e') {
			t.Fatalf("commit: %+v", s)
		}
		return nil
	})
	inTx(t, db, func(tx *sql.Tx) error {
		s, err := Create(ctx, tx, terms, 1100, 2, validate)
		if err != nil {
			return err
		}
		if s.Status != "committed" {
			t.Fatalf("retry lost result: %+v", s)
		}
		changed := terms
		changed.TermsDigest = h('f')
		if _, err := Create(ctx, tx, changed, 1100, 2, validate); !errors.Is(err, ErrDenied) {
			t.Fatalf("changed retry: %v", err)
		}
		changed = terms
		changed.PolicyDigest = h('f')
		if _, err := Create(ctx, tx, changed, 1100, 2, validate); !errors.Is(err, ErrDenied) {
			t.Fatalf("changed policy retry: %v", err)
		}
		changed = terms
		changed.LeaseExpiresAtMS++
		if _, err := Create(ctx, tx, changed, 1100, 2, validate); !errors.Is(err, ErrDenied) {
			t.Fatalf("changed lease retry: %v", err)
		}
		if _, err := Vote(ctx, tx, terms, terms.FirstProfile, terms.FirstDevice, 900, validate, install); !errors.Is(err, ErrDenied) {
			t.Fatalf("committed vote: %v", err)
		}
		return nil
	})
}

func TestCompetingPendingAndGenerationCap(t *testing.T) {
	db := setup(t)
	ctx := context.Background()
	a, b := testTerms(h('1')), testTerms(h('2'))
	capture(t, db, a)
	inTx(t, db, func(tx *sql.Tx) error {
		if _, err := Create(ctx, tx, a, 900, 1, validate); err != nil {
			return err
		}
		if _, err := Create(ctx, tx, b, 900, 2, validate); err == nil {
			t.Fatal("competing pending proposal accepted")
		}
		return nil
	})
	inTx(t, db, func(tx *sql.Tx) error { return Terminalize(ctx, tx, a) })
	inTx(t, db, func(tx *sql.Tx) error {
		if _, err := Create(ctx, tx, b, 900, 1, validate); !errors.Is(err, ErrDenied) {
			t.Fatalf("terminal tombstone recycled: %v", err)
		}
		if _, err := Create(ctx, tx, b, 900, 2, validate); err != nil {
			return err
		}
		if _, err := Vote(ctx, tx, a, a.FirstProfile, a.FirstDevice, 900, validate, install); !errors.Is(err, ErrDenied) {
			t.Fatalf("invalidated vote: %v", err)
		}
		return nil
	})
}

func TestExpiryAndInvalidAuthority(t *testing.T) {
	db := setup(t)
	ctx := context.Background()
	a := testTerms(h('1'))
	capture(t, db, a)
	inTx(t, db, func(tx *sql.Tx) error { _, err := Create(ctx, tx, a, 900, 2, validate); return err })
	inTx(t, db, func(tx *sql.Tx) error {
		if _, err := Vote(ctx, tx, a, "mallory", "x", 900, validate, install); !errors.Is(err, ErrDenied) {
			t.Fatalf("foreign vote: %v", err)
		}
		if _, err := Vote(ctx, tx, a, a.FirstProfile, a.FirstDevice, 1000, validate, install); !errors.Is(err, ErrDenied) {
			t.Fatalf("expired vote: %v", err)
		}
		if err := Expire(ctx, tx, a, 999); !errors.Is(err, ErrDenied) {
			t.Fatalf("early expiry: %v", err)
		}
		return Expire(ctx, tx, a, 1000)
	})
	inTx(t, db, func(tx *sql.Tx) error {
		s, err := Load(ctx, tx, a)
		if err != nil {
			return err
		}
		if s.Status != "expired" {
			t.Fatalf("expiry: %+v", s)
		}
		return nil
	})
}

func TestCreateRequiresExpiredPredecessorAndLiveOffer(t *testing.T) {
	db := setup(t)
	ctx := context.Background()
	a := testTerms(h('8'))
	capture(t, db, a) // The retained predecessor expires at 800 ms.
	inTx(t, db, func(tx *sql.Tx) error {
		if _, err := Create(ctx, tx, a, 799, 2, validate); !errors.Is(err, ErrDenied) {
			t.Fatalf("pre-expiry operation: %v", err)
		}
		if _, err := Create(ctx, tx, a, 1000, 2, validate); !errors.Is(err, ErrDenied) {
			t.Fatalf("expired challenge: %v", err)
		}
		return nil
	})
	inTx(t, db, func(tx *sql.Tx) error {
		s, err := Create(ctx, tx, a, 800, 2, validate)
		if err != nil || s.Status != "pending" {
			t.Fatalf("first eligible instant: %+v, %v", s, err)
		}
		return nil
	})
	inTx(t, db, func(tx *sql.Tx) error {
		if _, err := Create(ctx, tx, a, 1100, 2, validate); !errors.Is(err, ErrDenied) {
			t.Fatalf("expired pending retry: %v", err)
		}
		return nil
	})
}

func TestMissingPreExpirySnapshotFailsClosed(t *testing.T) {
	db := setup(t)
	ctx := context.Background()
	a := testTerms(h('5'))
	inTx(t, db, func(tx *sql.Tx) error {
		if _, err := Create(ctx, tx, a, 900, 2, validate); !errors.Is(err, ErrDenied) {
			t.Fatalf("no snapshot: %v", err)
		}
		p := Predecessor{
			RelayID: a.RelayID, GenerationID: a.GenerationID,
			FirstProfile: a.FirstProfile, FirstDevice: a.FirstDevice,
			SecondProfile: a.SecondProfile, SecondDevice: a.SecondDevice,
			ConsentDigest: a.PredecessorDigest, ConsentFence: a.PredecessorFence,
			OfferDigest: h('f'), FirstRevision: a.FirstRevision, SecondRevision: a.SecondRevision,
			FirstGrant: h('1'), SecondGrant: h('2'), FirstRoster: h('3'), SecondRoster: h('4'),
			ExpiresAtMS: 800,
		}
		if err := CapturePredecessor(ctx, tx, p, 800, 2,
			func(context.Context, *sql.Tx, Predecessor) error { return nil }); !errors.Is(err, ErrDenied) {
			t.Fatalf("late capture: %v", err)
		}
		return nil
	})
}
