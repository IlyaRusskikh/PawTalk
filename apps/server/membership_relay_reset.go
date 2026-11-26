package main

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"pawtalk/server/internal/relaypolicy"
)

// Order follows foreign keys. Removing the old singleton last keeps the scope
// available throughout the transaction. Broker data lives outside these tables.
var relayResetTables = []string{
	"relay_friend_request_publications",
	"relay_friend_request_reservations",
	"relay_friend_code_uses",
	"relay_friend_codes",
	"relay_session_rosters",
	"relay_admission_grants",
	"relay_community_memberships",
	"relay_membership_revocations",
	"relay_server_authority",
}

var relayScopedResetTables = []string{
	"relay_friend_request_publications",
	"relay_friend_request_reservations",
	"relay_friend_code_uses",
	"relay_friend_codes",
	"relay_session_rosters",
}

// resetGeneration is the SQL half of an explicitly authorized reset. The
// caller must hold the runtime fence, authenticate the exact old/new scope and
// approved head against the local authority, and isolate old broker and
// attachment generations before using this operation.
func (authority relayAuthorityDatabase) resetGeneration(ctx context.Context, previous relaypolicy.FriendCodeScope,
	approved relayHostAuthorityHead) error {
	if !authority.valid() || !validHexID(previous.RelayID, 64) || !validHexID(previous.GenerationID, 64) ||
		previous.GenerationID == authority.scope.GenerationID {
		return errRelayServerAuthorityMismatch
	}
	planned, err := planRelayGenesis(ctx, authority.scope, approved.Operation)
	if err != nil {
		return err
	}
	if planned != approved {
		return errRelayServerAuthorityMismatch
	}
	tx, err := authority.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := verifyRelayResetWriteBoundary(ctx, tx); err != nil {
		return err
	}
	var table bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM main.sqlite_schema
		WHERE type='table' AND name='relay_server_authority')`).Scan(&table); err != nil {
		return err
	}
	if table {
		var current relaypolicy.FriendCodeScope
		err := tx.QueryRowContext(ctx, `SELECT relay_id,generation_id FROM main.relay_server_authority WHERE id=1`).
			Scan(&current.RelayID, &current.GenerationID)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			// A genuinely empty Server may never have completed first genesis.
			// installGenesis below still rejects every surviving Relay row.
		case err != nil:
			return err
		case current == authority.scope:
			head, err := authority.current(ctx, tx)
			if err != nil {
				return err
			}
			if head != approved {
				return errRelayServerAuthorityMismatch
			}
			return requirePristineRelayState(ctx, tx)
		case current != previous:
			return errRelayServerAuthorityMismatch
		default:
			if err := clearPreviousRelayState(ctx, tx, previous); err != nil {
				return err
			}
		}
	}
	if err := relaypolicy.EnsureSchema(ctx, tx); err != nil {
		return err
	}
	if err := authority.installGenesis(ctx, tx, approved); err != nil {
		return err
	}
	return tx.Commit()
}

func clearPreviousRelayState(ctx context.Context, tx *sql.Tx, previous relaypolicy.FriendCodeScope) error {
	for _, table := range relayScopedResetTables {
		var foreign bool
		err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM main."+table+" WHERE relay_id IS NOT ? OR generation_id IS NOT ?)",
			previous.RelayID, previous.GenerationID).Scan(&foreign)
		if err != nil {
			return err
		}
		if foreign {
			return errRelayServerAuthorityMismatch
		}
	}
	for _, table := range relayResetTables {
		if _, err := tx.ExecContext(ctx, "DELETE FROM main."+table); err != nil {
			return err
		}
	}
	return nil
}

func verifyRelayResetWriteBoundary(ctx context.Context, tx *sql.Tx) error {
	// Schema names are fixed above. Unknown triggers or cross-table FK
	// delete actions could otherwise mutate Community during a Relay reset.
	names := "'" + strings.Join(relayResetTables, "','") + "'"
	var unsafe bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM main.sqlite_schema WHERE type='trigger'
			AND tbl_name COLLATE NOCASE IN ('relay_policy_schema',`+names+`)
		UNION ALL
		SELECT 1 FROM temp.sqlite_schema
			WHERE (type IN ('table','view') AND name COLLATE NOCASE IN ('relay_policy_schema',`+names+`))
			OR (type='trigger' AND tbl_name COLLATE NOCASE IN ('relay_policy_schema',`+names+`))
		UNION ALL
		SELECT 1 FROM pragma_table_list WHERE "schema"='main'
			AND name COLLATE NOCASE IN ('relay_policy_schema',`+names+`) AND (type!='table' OR strict=0)
		UNION ALL
		SELECT 1 FROM main.sqlite_schema AS source JOIN pragma_foreign_key_list(source.name, 'main') AS fk
			WHERE source.type='table' AND source.name COLLATE NOCASE NOT IN (`+names+`)
			AND fk."table" COLLATE NOCASE IN (`+names+`)
			AND fk.on_delete IN ('CASCADE','SET NULL','SET DEFAULT')
	)`).Scan(&unsafe)
	if err != nil {
		return err
	}
	if unsafe {
		return errRelayServerAuthorityMismatch
	}
	return nil
}
