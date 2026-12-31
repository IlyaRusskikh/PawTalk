package main

import (
	"strings"
	"testing"
)

func TestRelayF6StoppedSuccessorMigrationPreservesF5AndFencesDowngrade(t *testing.T) {
	ctx := t.Context()
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	authority := fixture.gate.authority
	tx, err := authority.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	v4, err := authority.planRelayPreacceptMigration(ctx, tx, fixture.initial, strings.Repeat("d", 64))
	_ = tx.Rollback()
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.commitPreparedRelayPreacceptMigration(ctx, fixture.initial, v4); err != nil {
		t.Fatal(err)
	}
	authority.protocol = 4
	tx, err = authority.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	v5, err := authority.planRelayDecisionHeadMigration(ctx, tx, v4, strings.Repeat("e", 64))
	_ = tx.Rollback()
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.commitPreparedRelayDecisionHeadMigration(ctx, v4, v5); err != nil {
		t.Fatal(err)
	}
	authority.protocol = 5
	tx, err = authority.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if head, err := authority.current(ctx, tx); err != nil || head != v5 {
		t.Fatalf("F5 data changed before migration: %+v %v", head, err)
	}
	planned, err := authority.planRelaySuccessorPreKeyMigration(ctx, tx, v5, strings.Repeat("f", 64))
	_ = tx.Rollback()
	if err != nil {
		t.Fatal(err)
	}
	if planned.Revision != v5.Revision+1 || planned.Digest == v5.Digest {
		t.Fatal("F6 successor not distinct")
	}
	if err := authority.commitPreparedRelaySuccessorPreKeyMigration(ctx, v5, planned); err != nil {
		t.Fatal(err)
	}
	if err := authority.commitPreparedRelaySuccessorPreKeyMigration(ctx, v5, planned); err != nil {
		t.Fatal(err)
	}
	tx, err = authority.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.current(ctx, tx); err == nil {
		t.Fatal("F5 Server accepted F6 room")
	}
	f6 := authority
	f6.protocol = 6
	if head, err := f6.current(ctx, tx); err != nil || head != planned {
		t.Fatalf("F6 room rejected: %+v %v", head, err)
	}
	_ = tx.Rollback()
}
