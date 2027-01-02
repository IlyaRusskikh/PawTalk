package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
)

const FriendDecisionRosterPinsTable = "relay_friend_decision_roster_pins"
const FriendDecisionRosterRefsTable = "relay_friend_decision_roster_refs"
const FriendDecisionRosterPinMaxBytes = 8192

var ErrFriendDecisionRosterPinDenied = errors.New("friend decision roster pin denied")

type FriendDecisionRosterPin struct {
	RequesterID, RequestID, EventDigest string
	ProfileID, DeviceID, DeviceKey      string
	RosterHead, RosterProofJSON         string
	OriginProtocol, DecisionEpoch       int
}

// A signed roster proof is stored once for each exact head; event references
// remain until generation reset, including CLOSED tombstones. Ordinary roster
// history may prune after 16 revisions and cannot be used as this witness.
func InstallFriendDecisionRosterPinsSchema(ctx context.Context, tx *sql.Tx) error {
	if tx == nil {
		return ErrFriendDecisionRosterPinDenied
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE main.relay_friend_decision_roster_pins (
		relay_id TEXT NOT NULL, generation_id TEXT NOT NULL,
		profile_id TEXT NOT NULL, roster_head TEXT NOT NULL,
		roster_proof_json TEXT NOT NULL,
		PRIMARY KEY(relay_id,generation_id,profile_id,roster_head),
		CHECK(length(profile_id)=64 AND length(roster_head)=64),
		CHECK(length(roster_proof_json) BETWEEN 2 AND 8192)
	) STRICT, WITHOUT ROWID`); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `CREATE TABLE main.relay_friend_decision_roster_refs (
		relay_id TEXT NOT NULL, generation_id TEXT NOT NULL,
		requester_id TEXT NOT NULL, request_id TEXT NOT NULL, event_digest TEXT NOT NULL,
		decision_epoch INTEGER NOT NULL CHECK(decision_epoch BETWEEN 1 AND 17),
		device_id TEXT NOT NULL, device_key TEXT NOT NULL,
		profile_id TEXT NOT NULL, roster_head TEXT NOT NULL,
		origin_protocol INTEGER NOT NULL CHECK(origin_protocol IN (6,7)),
		PRIMARY KEY(relay_id,generation_id,requester_id,request_id,event_digest,
			decision_epoch,device_id,roster_head),
		FOREIGN KEY(relay_id,generation_id,profile_id,roster_head)
			REFERENCES relay_friend_decision_roster_pins(relay_id,generation_id,profile_id,roster_head),
		CHECK(length(requester_id)=64 AND length(request_id)=64 AND length(event_digest)=64
			AND length(device_id)=64 AND length(profile_id)=64 AND length(roster_head)=64)
	) STRICT, WITHOUT ROWID`)
	return err
}

// Caller verifies signed proof, key membership, chain ancestry, Host head and
// grant before this transaction. This primitive only stores immutable bytes.
// The Host-qualified admission budget is enforced separately before use.
func InsertFriendDecisionRosterPin(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	p FriendDecisionRosterPin) error {
	if tx == nil || !scope.valid() || !validDecisionHex(p.RequesterID) ||
		!validDecisionHex(p.RequestID) || !validDecisionHex(p.EventDigest) ||
		!validDecisionHex(p.ProfileID) || !validDecisionHex(p.DeviceID) ||
		!validDecisionHex(p.RosterHead) || p.DeviceKey == "" ||
		len(p.RosterProofJSON) < 2 || len(p.RosterProofJSON) > FriendDecisionRosterPinMaxBytes ||
		(p.OriginProtocol != 6 && p.OriginProtocol != 7) ||
		p.DecisionEpoch < 1 || p.DecisionEpoch > 17 {
		return ErrFriendDecisionRosterPinDenied
	}
	if err := StoreFriendDecisionRosterProof(ctx, tx, scope, p.ProfileID, p.RosterHead, p.RosterProofJSON); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO main.relay_friend_decision_roster_refs
		(relay_id,generation_id,requester_id,request_id,event_digest,decision_epoch,
		device_id,device_key,profile_id,roster_head,origin_protocol)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`, scope.RelayID, scope.GenerationID,
		p.RequesterID, p.RequestID, p.EventDigest, p.DecisionEpoch,
		p.DeviceID, p.DeviceKey, p.ProfileID, p.RosterHead, p.OriginProtocol)
	if err != nil {
		return ErrFriendDecisionRosterPinDenied
	}
	return nil
}

// The signed roster proof is retained for a decision genesis or handoff even
// before any preaccept event exists. The caller verifies the exact root,
// device key, head, and Host-pinned transition; this primitive never grants a
// device access and refuses replacement with different bytes.
func StoreFriendDecisionRosterProof(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	profileID, rosterHead, proofJSON string) error {
	if tx == nil || !scope.valid() || !validDecisionHex(profileID) || !validDecisionHex(rosterHead) ||
		len(proofJSON) < 2 || len(proofJSON) > FriendDecisionRosterPinMaxBytes {
		return ErrFriendDecisionRosterPinDenied
	}
	var existing string
	err := tx.QueryRowContext(ctx, `SELECT roster_proof_json FROM main.relay_friend_decision_roster_pins
		WHERE relay_id=? AND generation_id=? AND profile_id=? AND roster_head=?`,
		scope.RelayID, scope.GenerationID, profileID, rosterHead).Scan(&existing)
	if err == sql.ErrNoRows {
		_, err = tx.ExecContext(ctx, `INSERT INTO main.relay_friend_decision_roster_pins
			(relay_id,generation_id,profile_id,roster_head,roster_proof_json) VALUES(?,?,?,?,?)`,
			scope.RelayID, scope.GenerationID, profileID, rosterHead, proofJSON)
	} else if err == nil && existing != proofJSON {
		return ErrFriendDecisionRosterPinDenied
	}
	if err != nil {
		return ErrFriendDecisionRosterPinDenied
	}
	return nil
}
