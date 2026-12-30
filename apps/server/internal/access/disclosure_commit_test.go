package access

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

type testDisclosureGuard struct {
	beforeCalls int
	finalCalls  int
	unobserved  int
	beforeError error
	finalError  error
}

func (g *testDisclosureGuard) AtBegin(context.Context, *sql.Tx) error {
	if g.unobserved != 0 {
		return errors.New("Host continuity lost")
	}
	return nil
}

func (g *testDisclosureGuard) BeforeCommit(ctx context.Context, tx *sql.Tx) (func(context.Context, bool) error, error) {
	g.beforeCalls++
	if _, err := tx.ExecContext(ctx, `INSERT INTO disclosure_marker(value) VALUES ('prepared')`); err != nil {
		return nil, err
	}
	if g.beforeError != nil {
		return nil, g.beforeError
	}
	return func(_ context.Context, committed bool) error {
		if !committed {
			return errors.New("commit not confirmed")
		}
		g.finalCalls++
		return g.finalError
	}, nil
}

func (g *testDisclosureGuard) UnobservedCommit(error) { g.unobserved++ }

func TestDisclosureCommitGuardPreservesCommunity(t *testing.T) {
	for _, scenario := range []struct {
		name             string
		beforeError      error
		finalError       error
		wantPreparedRows int
	}{
		{name: "observed", wantPreparedRows: 1},
		{name: "host prepare unavailable", beforeError: errors.New("host unavailable")},
		{name: "host finalize unavailable", finalError: errors.New("host unavailable"), wantPreparedRows: 1},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			db, store := openTestPolicy(t, filepath.Join(t.TempDir(), "policy.db"))
			ctx := context.Background()
			if _, err := db.ExecContext(ctx, `CREATE TABLE community_write(value TEXT); CREATE TABLE disclosure_marker(value TEXT)`); err != nil {
				t.Fatal(err)
			}
			guard := &testDisclosureGuard{beforeError: scenario.beforeError, finalError: scenario.finalError}
			unregister, err := RegisterDisclosureCommitGuard(db, guard)
			if err != nil {
				t.Fatal(err)
			}
			defer unregister()
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO community_write(value) VALUES ('ordinary')`); err != nil {
				t.Fatal(err)
			}
			if err := store.commit(ctx, tx); err != nil {
				t.Fatal(err)
			}
			var ordinary, prepared int
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM community_write`).Scan(&ordinary); err != nil {
				t.Fatal(err)
			}
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM disclosure_marker`).Scan(&prepared); err != nil {
				t.Fatal(err)
			}
			if ordinary != 1 || prepared != scenario.wantPreparedRows {
				t.Fatalf("ordinary=%d prepared=%d", ordinary, prepared)
			}
			if guard.beforeCalls != 1 {
				t.Fatalf("before calls=%d", guard.beforeCalls)
			}
			check, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			fresh := VerifyDisclosureGuarded(ctx, db, check)
			_ = check.Rollback()
			if (scenario.beforeError != nil || scenario.finalError != nil) && fresh == nil {
				t.Fatal("Host failure accepted after SQLite commit")
			}
			if scenario.beforeError == nil && scenario.finalError == nil && fresh != nil {
				t.Fatalf("finalized Host guard rejected: %v", fresh)
			}
			if scenario.beforeError != nil || scenario.finalError != nil {
				if guard.unobserved != 1 {
					t.Fatalf("unobserved=%d", guard.unobserved)
				}
			} else if guard.finalCalls != 1 || guard.unobserved != 0 {
				t.Fatalf("final=%d unobserved=%d", guard.finalCalls, guard.unobserved)
			}
		})
	}
}

func TestDisclosureStrictConsentCommit(t *testing.T) {
	for _, scenario := range []struct {
		name        string
		beforeError error
		finalError  error
		wantRows    int
	}{
		{name: "prepared and finalized", wantRows: 1},
		{name: "prepare failed", beforeError: errors.New("Host unavailable")},
		{name: "finalize failed", finalError: errors.New("Host unavailable"), wantRows: 1},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			db, _ := openTestPolicy(t, filepath.Join(t.TempDir(), "policy.db"))
			ctx := context.Background()
			if _, err := db.ExecContext(ctx, `CREATE TABLE consent(value TEXT); CREATE TABLE disclosure_marker(value TEXT)`); err != nil {
				t.Fatal(err)
			}
			guard := &testDisclosureGuard{beforeError: scenario.beforeError, finalError: scenario.finalError}
			unregister, err := RegisterDisclosureCommitGuard(db, guard)
			if err != nil {
				t.Fatal(err)
			}
			defer unregister()
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			permit, err := VerifyDisclosureStrict(ctx, db, tx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO consent(value) VALUES ('active')`); err != nil {
				t.Fatal(err)
			}
			err = CommitDisclosureStrict(ctx, db, tx, permit)
			if (err != nil) != (scenario.beforeError != nil || scenario.finalError != nil) {
				t.Fatalf("unexpected strict result: %v", err)
			}
			var rows int
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM consent`).Scan(&rows); err != nil || rows != scenario.wantRows {
				t.Fatalf("consent persisted after failed PREPARE: rows=%d error=%v", rows, err)
			}
			check, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			fresh := VerifyDisclosureGuarded(ctx, db, check)
			_ = check.Rollback()
			if (fresh != nil) != (scenario.beforeError != nil || scenario.finalError != nil) {
				t.Fatalf("Host failure accepted: %v", fresh)
			}
		})
	}
}

func TestDisclosureStrictRequiresExactPreMutationPermit(t *testing.T) {
	db, _ := openTestPolicy(t, filepath.Join(t.TempDir(), "policy.db"))
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, `CREATE TABLE consent(value TEXT); CREATE TABLE disclosure_marker(value TEXT)`); err != nil {
		t.Fatal(err)
	}
	guard := &testDisclosureGuard{}
	unregister, err := RegisterDisclosureCommitGuard(db, guard)
	if err != nil {
		t.Fatal(err)
	}
	defer unregister()
	write := func() *sql.Tx {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO consent(value) VALUES ('active')`); err != nil {
			t.Fatal(err)
		}
		return tx
	}
	if err := CommitDisclosureStrict(ctx, db, write(), nil); err == nil {
		t.Fatal("strict writer committed without a pre-mutation Host check")
	}
	checked, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	permit, err := VerifyDisclosureStrict(ctx, db, checked)
	if err != nil {
		t.Fatal(err)
	}
	if err := checked.Rollback(); err != nil {
		t.Fatal(err)
	}
	other, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := CommitDisclosureStrict(ctx, db, other, permit); err == nil {
		t.Fatal("strict writer accepted another transaction's permit")
	}
	checked, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	permit, err = VerifyDisclosureStrict(ctx, db, checked)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checked.ExecContext(ctx, `INSERT INTO consent(value) VALUES ('active')`); err != nil {
		t.Fatal(err)
	}
	if err := CommitDisclosureStrict(ctx, db, checked, permit); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM consent`).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("strict permit persisted %d rows: %v", rows, err)
	}
}
