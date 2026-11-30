package main

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
)

func TestRelayDirectConsentRefreshLedgerAuthorityAndReset(t *testing.T) {
	publisher, _, _, fixture := newDirectConsentPublisherFixture(t)
	ctx := t.Context()
	tx := fixture.tx(t)
	defer tx.Rollback()

	digest := func() string {
		t.Helper()
		digest, err := publisher.gate.authority.authorityDigest(ctx, tx)
		if err != nil {
			t.Fatal(err)
		}
		return digest
	}
	baseline := digest()
	record := relayDirectConsentRefreshRecord{
		anchorDigest: strings.Repeat("a", 64), digest: strings.Repeat("b", 64),
	}
	if _, err := loadRelayDirectConsentRefresh(ctx, tx, fixture.scope, record.anchorDigest); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing optional ledger: %v", err)
	}
	if _, err := tx.ExecContext(ctx, relayDirectConsentRefreshSchema); err != nil {
		t.Fatal(err)
	}
	if digest() != baseline {
		t.Fatal("an empty optional ledger changed the legacy digest")
	}

	foreign := fixture.scope
	foreign.GenerationID = strings.Repeat("9", 64)
	if err := saveRelayDirectConsentRefresh(ctx, tx, foreign, record, 1); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("foreign generation saved: %v", err)
	}
	if err := saveRelayDirectConsentRefresh(ctx, tx, fixture.scope, record, 1); err != nil {
		t.Fatal(err)
	}
	issued := digest()
	if issued == baseline {
		t.Fatal("an issued refresh was omitted from the authority digest")
	}
	if _, err := loadRelayDirectConsentRefresh(ctx, tx, foreign, record.anchorDigest); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("foreign generation read: %v", err)
	}

	record.confirmations = 2
	if err := saveRelayDirectConsentRefresh(ctx, tx, fixture.scope, record, 1); err != nil {
		t.Fatalf("confirmation at capacity: %v", err)
	}
	if got, err := loadRelayDirectConsentRefresh(ctx, tx, fixture.scope, record.anchorDigest); err != nil || got != record {
		t.Fatalf("load confirmed record: %+v, %v", got, err)
	}
	if digest() == issued {
		t.Fatal("confirmation was omitted from the authority digest")
	}

	another := relayDirectConsentRefreshRecord{anchorDigest: strings.Repeat("c", 64), digest: strings.Repeat("d", 64)}
	if err := saveRelayDirectConsentRefresh(ctx, tx, fixture.scope, another, 1); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("insert beyond capacity: %v", err)
	}
	if err := requireEmptyRelayResetTables(ctx, tx); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("populated Relay state treated as empty: %v", err)
	}
	if err := clearPreviousRelayState(ctx, tx, fixture.scope); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM main.relay_direct_consent_refreshes`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("refresh retained after reset: %d, %v", rows, err)
	}
}
