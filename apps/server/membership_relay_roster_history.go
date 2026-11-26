package main

import (
	"context"
	"database/sql"
	"encoding/json"

	"pawtalk/server/internal/relaypolicy"
)

const relayRosterHistoryTable = "relay_session_roster_history"
const relayRosterHistoryLimit = 16

// Called only for an accepted replacement on the same writer transaction.
func archiveRelayRoster(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, previous verifiedRelayRoster) error {
	present, err := relayStrictRouteTablePresent(ctx, tx, relayRosterHistoryTable)
	if err != nil || !present {
		return err
	}
	encoded, err := json.Marshal(previous.proof)
	if err != nil || len(encoded) > relayRosterProofLimit {
		return errRelayRosterDenied
	}
	revision := previous.proof.Record.Revision
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO main.relay_session_roster_history (relay_id,generation_id,profile_id,revision,proof)
		VALUES (?,?,?,?,?)`, scope.RelayID, scope.GenerationID, previous.profileID, revision, string(encoded)); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		DELETE FROM main.relay_session_roster_history
		WHERE relay_id=? AND generation_id=? AND profile_id=? AND revision<=?`,
		scope.RelayID, scope.GenerationID, previous.profileID, revision-relayRosterHistoryLimit)
	return err
}

func relayRosterFollows(previous, next verifiedRelayRoster) bool {
	return previous.proof.Root == next.proof.Root && next.proof.Record.Revision == previous.proof.Record.Revision+1 &&
		next.proof.Record.Predecessor == previous.head && (next.authority == previous.authority ||
		transferredRelayRoster(next, previous.proof.Record.Revision, previous.head, previous.authority))
}

// loadFriendRosterChain returns the recipient's exact known head and any
// intermediate proofs. Expired records are valid as continuity evidence. The
// caller separately authorizes the request and checks the live terminal head.
func loadFriendRosterChain(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	current storedRelayRoster, knownRevision int64, knownHead string) ([]relayRosterProof, error) {
	count := current.proof.Record.Revision - knownRevision
	if tx == nil || current.quarantined || knownRevision < 1 || !validHexID(knownHead, 64) ||
		count < 1 || count > relayRosterHistoryLimit {
		return nil, errRelayRosterDenied
	}
	present, err := relayStrictRouteTablePresent(ctx, tx, relayRosterHistoryTable)
	if err != nil {
		return nil, err
	}
	if !present {
		return nil, errRelayRosterDenied
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT proof FROM main.relay_session_roster_history
		WHERE relay_id=? AND generation_id=? AND profile_id=? AND revision>=? AND revision<?
		ORDER BY revision`, scope.RelayID, scope.GenerationID, current.profileID, knownRevision, current.proof.Record.Revision)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	chain := make([]relayRosterProof, 0, count)
	var previous verifiedRelayRoster
	for rows.Next() {
		var encoded string
		if err := rows.Scan(&encoded); err != nil {
			return nil, err
		}
		var proof relayRosterProof
		if len(encoded) > relayRosterProofLimit || json.Unmarshal([]byte(encoded), &proof) != nil ||
			proof.Record.Revision != knownRevision+int64(len(chain)) || proof.Root != current.proof.Root {
			return nil, errRelayRosterDenied
		}
		verified, err := verifyRelayRoster(proof)
		if err != nil || (len(chain) == 0 && verified.head != knownHead) ||
			(len(chain) != 0 && !relayRosterFollows(previous, verified)) {
			return nil, errRelayRosterDenied
		}
		chain = append(chain, proof)
		previous = verified
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if int64(len(chain)) != count || !relayRosterFollows(previous, current.verifiedRelayRoster) {
		return nil, errRelayRosterDenied
	}
	return chain, nil
}
