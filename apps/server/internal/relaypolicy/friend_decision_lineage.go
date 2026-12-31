package relaypolicy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
)

const FriendDecisionLineageTable = "relay_friend_decision_lineage"

var ErrFriendDecisionLineageDenied = errors.New("friend decision lineage denied")

// Every confirmed handoff has one immutable, Host-projected signed edge. The
// proof verifier lives above this ledger; this type never grants a route.
type FriendDecisionLineage struct {
	RequesterID, RequestID, RequestDigest, RecipientID string
	FromEpoch, ToEpoch                                 int
	PredecessorHead, SuccessorHead                     string
	OriginProtocol, PredecessorProtocol                int
	TransferDigest, RequesterAckDigest                 string
	ConfirmationDigest, RosterHead                     string
	IntentJSON, RequesterAckJSON, ConfirmationJSON     string
	ProofDigest                                        string
}

func (edge FriendDecisionLineage) valid(scope FriendCodeScope) bool {
	if !scope.valid() || !validDecisionHex(edge.RequesterID) || !validDecisionHex(edge.RequestID) ||
		!validDecisionHex(edge.RequestDigest) || !validDecisionHex(edge.RecipientID) ||
		!validDecisionHex(edge.PredecessorHead) || !validDecisionHex(edge.SuccessorHead) ||
		!validDecisionHex(edge.TransferDigest) || !validDecisionHex(edge.RequesterAckDigest) ||
		!validDecisionHex(edge.ConfirmationDigest) || !validDecisionHex(edge.RosterHead) ||
		!validDecisionHex(edge.ProofDigest) ||
		edge.FromEpoch < 1 || edge.FromEpoch >= 17 || edge.ToEpoch != edge.FromEpoch+1 ||
		(edge.OriginProtocol != 6 && edge.OriginProtocol != 7) ||
		(edge.PredecessorProtocol != 6 && edge.PredecessorProtocol != 7) ||
		(edge.OriginProtocol == 6 && edge.PredecessorProtocol != 6) ||
		len(edge.IntentJSON) < 2 || len(edge.IntentJSON) > 2048 ||
		len(edge.RequesterAckJSON) < 2 || len(edge.RequesterAckJSON) > 2048 ||
		len(edge.ConfirmationJSON) < 2 || len(edge.ConfirmationJSON) > 2048 {
		return false
	}
	for _, encoded := range []string{edge.IntentJSON, edge.RequesterAckJSON, edge.ConfirmationJSON} {
		if !json.Valid([]byte(encoded)) || encoded[0] != '{' {
			return false
		}
	}
	return edge.RequesterID != edge.RecipientID && edge.PredecessorHead != edge.SuccessorHead &&
		edge.TransferDigest == decisionProofSHA(edge.IntentJSON) &&
		edge.RequesterAckDigest == decisionProofSHA(edge.RequesterAckJSON) &&
		edge.ConfirmationDigest == decisionProofSHA(edge.ConfirmationJSON) &&
		edge.SuccessorHead == edge.ConfirmationDigest && edge.ProofDigest == edge.proofDigest(scope)
}

func decisionProofSHA(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

type friendDecisionLineageWire struct {
	Version int `json:"version"`
	Scope   struct {
		RelayID       string `json:"relayId"`
		GenerationID  string `json:"generationId"`
		RequesterID   string `json:"requesterId"`
		RecipientID   string `json:"recipientId"`
		RequestID     string `json:"requestId"`
		RequestDigest string `json:"requestDigest"`
	} `json:"scope"`
	PredecessorProtocol int             `json:"predecessorProtocol"`
	OriginProtocol      int             `json:"originProtocol"`
	FromEpoch           int             `json:"fromEpoch"`
	ToEpoch             int             `json:"toEpoch"`
	PredecessorHead     string          `json:"predecessorHead"`
	SuccessorHead       string          `json:"successorHead"`
	RosterHead          string          `json:"rosterHead"`
	Intent              json.RawMessage `json:"intent"`
	RequesterAck        json.RawMessage `json:"requesterAck"`
	Confirmation        json.RawMessage `json:"confirmation"`
}

func (edge FriendDecisionLineage) proofDigest(scope FriendCodeScope) string {
	var wire friendDecisionLineageWire
	wire.Version = 1
	wire.Scope.RelayID, wire.Scope.GenerationID = scope.RelayID, scope.GenerationID
	wire.Scope.RequesterID, wire.Scope.RecipientID = edge.RequesterID, edge.RecipientID
	wire.Scope.RequestID, wire.Scope.RequestDigest = edge.RequestID, edge.RequestDigest
	wire.PredecessorProtocol, wire.OriginProtocol = edge.PredecessorProtocol, edge.OriginProtocol
	wire.FromEpoch, wire.ToEpoch = edge.FromEpoch, edge.ToEpoch
	wire.PredecessorHead, wire.SuccessorHead, wire.RosterHead = edge.PredecessorHead, edge.SuccessorHead, edge.RosterHead
	wire.Intent, wire.RequesterAck, wire.Confirmation = json.RawMessage(edge.IntentJSON),
		json.RawMessage(edge.RequesterAckJSON), json.RawMessage(edge.ConfirmationJSON)
	encoded, err := json.Marshal(wire)
	if err != nil || len(encoded) > 8192 {
		return ""
	}
	return decisionProofSHA(string(encoded))
}

func (edge FriendDecisionLineage) CanonicalProofDigest(scope FriendCodeScope) string {
	return edge.proofDigest(scope)
}

func InstallFriendDecisionLineageSchema(ctx context.Context, tx *sql.Tx) error {
	if tx == nil {
		return ErrUnsupportedSchema
	}
	_, err := tx.ExecContext(ctx, `CREATE TABLE main.relay_friend_decision_lineage (
		relay_id TEXT NOT NULL,generation_id TEXT NOT NULL,
		requester_id TEXT NOT NULL,request_id TEXT NOT NULL,request_digest TEXT NOT NULL,
		recipient_id TEXT NOT NULL,from_epoch INTEGER NOT NULL CHECK(from_epoch BETWEEN 1 AND 16),
		to_epoch INTEGER NOT NULL CHECK(to_epoch=from_epoch+1),
		predecessor_head TEXT NOT NULL,successor_head TEXT NOT NULL,
		origin_protocol INTEGER NOT NULL CHECK(origin_protocol IN (6,7)),
		predecessor_protocol INTEGER NOT NULL CHECK(predecessor_protocol IN (6,7)),
		transfer_digest TEXT NOT NULL,requester_ack_digest TEXT NOT NULL,
		confirmation_digest TEXT NOT NULL,roster_head TEXT NOT NULL,
		intent_json TEXT NOT NULL,requester_ack_json TEXT NOT NULL,confirmation_json TEXT NOT NULL,
		proof_digest TEXT NOT NULL,
		PRIMARY KEY(relay_id,generation_id,requester_id,request_id,from_epoch),
		CHECK(length(relay_id)=64 AND length(generation_id)=64 AND length(requester_id)=64
			AND length(request_id)=64 AND length(request_digest)=64 AND length(recipient_id)=64
			AND length(predecessor_head)=64 AND length(successor_head)=64
			AND length(transfer_digest)=64 AND length(requester_ack_digest)=64
			AND length(confirmation_digest)=64 AND length(roster_head)=64 AND length(proof_digest)=64),
		CHECK(length(intent_json) BETWEEN 2 AND 2048 AND json_valid(intent_json)),
		CHECK(length(requester_ack_json) BETWEEN 2 AND 2048 AND json_valid(requester_ack_json)),
		CHECK(length(confirmation_json) BETWEEN 2 AND 2048 AND json_valid(confirmation_json))
	) STRICT, WITHOUT ROWID`)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `CREATE TRIGGER main.relay_friend_lineage_no_update
		BEFORE UPDATE ON main.relay_friend_decision_lineage BEGIN
			SELECT RAISE(ABORT,'friend lineage immutable');
		END`); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `CREATE TRIGGER main.relay_friend_lineage_required
		BEFORE UPDATE OF epoch,head_digest ON main.relay_friend_decision_heads
		WHEN NEW.epoch=OLD.epoch+1 AND OLD.epoch>=1 BEGIN
			SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM relay_friend_decision_lineage AS l
				WHERE l.relay_id=OLD.relay_id AND l.generation_id=OLD.generation_id
				AND l.requester_id=OLD.requester_id AND l.request_id=OLD.request_id
				AND l.request_digest=OLD.request_digest AND l.recipient_id=OLD.recipient_id
				AND l.from_epoch=OLD.epoch AND l.to_epoch=NEW.epoch
				AND l.predecessor_head=OLD.head_digest AND l.successor_head=NEW.head_digest
				AND l.transfer_digest=OLD.pending_digest AND l.requester_ack_digest=OLD.ack_digest
				AND l.confirmation_digest=NEW.head_digest)
			THEN RAISE(ABORT,'friend lineage missing') END;
		END`)
	return err
}

// Insert before ConfirmFriendDecisionTransfer in the same transaction. The
// trigger above prevents the head CAS from committing without this exact row.
// A retry is accepted only if every immutable field matches the stored row.
func InsertFriendDecisionLineage(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	edge FriendDecisionLineage) error {
	if tx == nil || !edge.valid(scope) {
		return ErrFriendDecisionLineageDenied
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO main.relay_friend_decision_lineage
		(relay_id,generation_id,requester_id,request_id,request_digest,recipient_id,
		from_epoch,to_epoch,predecessor_head,successor_head,origin_protocol,predecessor_protocol,
		transfer_digest,requester_ack_digest,confirmation_digest,roster_head,
		intent_json,requester_ack_json,confirmation_json,proof_digest)
		SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?
		WHERE EXISTS(SELECT 1 FROM main.relay_friend_decision_heads
			WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=?
			AND request_digest=? AND recipient_id=? AND epoch=? AND head_digest=?
			AND phase='TRANSFERRING' AND pending_digest=? AND ack_digest=?)`,
		scope.RelayID, scope.GenerationID, edge.RequesterID, edge.RequestID,
		edge.RequestDigest, edge.RecipientID, edge.FromEpoch, edge.ToEpoch,
		edge.PredecessorHead, edge.SuccessorHead, edge.OriginProtocol, edge.PredecessorProtocol,
		edge.TransferDigest, edge.RequesterAckDigest, edge.ConfirmationDigest, edge.RosterHead,
		edge.IntentJSON, edge.RequesterAckJSON, edge.ConfirmationJSON, edge.ProofDigest,
		scope.RelayID, scope.GenerationID, edge.RequesterID, edge.RequestID,
		edge.RequestDigest, edge.RecipientID, edge.FromEpoch, edge.PredecessorHead,
		edge.TransferDigest, edge.RequesterAckDigest)
	if err == nil {
		if count, countErr := result.RowsAffected(); countErr == nil && count == 1 {
			return nil
		}
	}
	var existing FriendDecisionLineage
	readErr := tx.QueryRowContext(ctx, `SELECT request_digest,recipient_id,from_epoch,to_epoch,
		predecessor_head,successor_head,origin_protocol,predecessor_protocol,
		transfer_digest,requester_ack_digest,confirmation_digest,roster_head,
		intent_json,requester_ack_json,confirmation_json,proof_digest
		FROM main.relay_friend_decision_lineage WHERE relay_id=? AND generation_id=?
		AND requester_id=? AND request_id=? AND from_epoch=?`, scope.RelayID,
		scope.GenerationID, edge.RequesterID, edge.RequestID, edge.FromEpoch).Scan(
		&existing.RequestDigest, &existing.RecipientID, &existing.FromEpoch, &existing.ToEpoch,
		&existing.PredecessorHead, &existing.SuccessorHead, &existing.OriginProtocol,
		&existing.PredecessorProtocol, &existing.TransferDigest, &existing.RequesterAckDigest,
		&existing.ConfirmationDigest, &existing.RosterHead, &existing.IntentJSON,
		&existing.RequesterAckJSON, &existing.ConfirmationJSON, &existing.ProofDigest)
	existing.RequesterID, existing.RequestID = edge.RequesterID, edge.RequestID
	if readErr != nil || existing != edge {
		return ErrFriendDecisionLineageDenied
	}
	// An exact duplicate during an uncommitted TRANSFERRING state is a safe
	// retry. A confirmed head is likewise read-only; the caller checks it.
	return nil
}

func ReadFriendDecisionLineage(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	requesterID, requestID string, fromEpoch int) (FriendDecisionLineage, error) {
	var edge FriendDecisionLineage
	if tx == nil || !scope.valid() || !validDecisionHex(requesterID) ||
		!validDecisionHex(requestID) || fromEpoch < 1 || fromEpoch >= 17 {
		return edge, ErrFriendDecisionLineageDenied
	}
	err := tx.QueryRowContext(ctx, `SELECT request_digest,recipient_id,from_epoch,to_epoch,
		predecessor_head,successor_head,origin_protocol,predecessor_protocol,
		transfer_digest,requester_ack_digest,confirmation_digest,roster_head,
		intent_json,requester_ack_json,confirmation_json,proof_digest
		FROM main.relay_friend_decision_lineage WHERE relay_id=? AND generation_id=?
		AND requester_id=? AND request_id=? AND from_epoch=?`, scope.RelayID,
		scope.GenerationID, requesterID, requestID, fromEpoch).Scan(
		&edge.RequestDigest, &edge.RecipientID, &edge.FromEpoch, &edge.ToEpoch,
		&edge.PredecessorHead, &edge.SuccessorHead, &edge.OriginProtocol,
		&edge.PredecessorProtocol, &edge.TransferDigest, &edge.RequesterAckDigest,
		&edge.ConfirmationDigest, &edge.RosterHead, &edge.IntentJSON,
		&edge.RequesterAckJSON, &edge.ConfirmationJSON, &edge.ProofDigest)
	edge.RequesterID, edge.RequestID = requesterID, requestID
	if err != nil || !edge.valid(scope) {
		return FriendDecisionLineage{}, ErrFriendDecisionLineageDenied
	}
	return edge, nil
}
