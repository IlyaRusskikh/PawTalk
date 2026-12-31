package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
)

const FriendDecisionEvidenceBudgetTable = "relay_friend_decision_evidence_budget"
const friendDecisionEvidenceRowCharge int64 = 512

var ErrFriendDecisionEvidenceCapacity = errors.New("friend decision evidence capacity unavailable")

// This is a signed Host-approved logical byte allowance for long-lived SQL
// evidence. It is separate from the physical JetStream TotalStoreBytes. The
// fixed row charge accounts for indexed identifiers and SQLite row overhead;
// raw payload bytes are charged only when newly retained or grown.
func InstallFriendDecisionEvidenceBudget(ctx context.Context, tx *sql.Tx,
	scope FriendCodeScope, approved DeviceMailboxBudgetSplitApproval) error {
	if tx == nil || !scope.valid() || approved.AuthorityEvidenceBytes < 0 {
		return ErrFriendDecisionEvidenceCapacity
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE main.relay_friend_decision_evidence_budget (
		relay_id TEXT NOT NULL, generation_id TEXT NOT NULL,
		max_bytes INTEGER NOT NULL CHECK(max_bytes>=0),
		used_bytes INTEGER NOT NULL CHECK(used_bytes>=0 AND used_bytes<=max_bytes),
		host_decision_digest TEXT NOT NULL,
		PRIMARY KEY(relay_id,generation_id), CHECK(length(host_decision_digest)=64)
	) STRICT, WITHOUT ROWID`); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO main.relay_friend_decision_evidence_budget
		(relay_id,generation_id,max_bytes,used_bytes,host_decision_digest) VALUES(?,?,?,0,?)`,
		scope.RelayID, scope.GenerationID, approved.AuthorityEvidenceBytes, approved.DecisionDigest)
	if err != nil {
		return err
	}
	for _, statement := range []string{
		`CREATE TRIGGER main.relay_friend_fence_charge_insert AFTER INSERT ON main.relay_friend_decision_event_fences BEGIN
			UPDATE relay_friend_decision_evidence_budget SET used_bytes=used_bytes+length(NEW.evidence_json)+512
			WHERE relay_id=NEW.relay_id AND generation_id=NEW.generation_id
			AND max_bytes-used_bytes>=length(NEW.evidence_json)+512;
			SELECT CASE WHEN changes()!=1 THEN RAISE(ABORT,'friend evidence capacity') END;
		END`,
		`CREATE TRIGGER main.relay_friend_fence_charge_update AFTER UPDATE OF evidence_json ON main.relay_friend_decision_event_fences
		WHEN length(NEW.evidence_json)>length(OLD.evidence_json) BEGIN
			UPDATE relay_friend_decision_evidence_budget SET used_bytes=used_bytes+
				(length(NEW.evidence_json)-length(OLD.evidence_json))
			WHERE relay_id=NEW.relay_id AND generation_id=NEW.generation_id
			AND max_bytes-used_bytes>=length(NEW.evidence_json)-length(OLD.evidence_json);
			SELECT CASE WHEN changes()!=1 THEN RAISE(ABORT,'friend evidence capacity') END;
		END`,
		`CREATE TRIGGER main.relay_friend_roster_pin_charge AFTER INSERT ON main.relay_friend_decision_roster_pins BEGIN
			UPDATE relay_friend_decision_evidence_budget SET used_bytes=used_bytes+length(NEW.roster_proof_json)+512
			WHERE relay_id=NEW.relay_id AND generation_id=NEW.generation_id
			AND max_bytes-used_bytes>=length(NEW.roster_proof_json)+512;
			SELECT CASE WHEN changes()!=1 THEN RAISE(ABORT,'friend evidence capacity') END;
		END`,
		`CREATE TRIGGER main.relay_friend_roster_ref_charge AFTER INSERT ON main.relay_friend_decision_roster_refs BEGIN
			SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM relay_friend_decision_roster_pins
				WHERE relay_id=NEW.relay_id AND generation_id=NEW.generation_id
				AND profile_id=NEW.profile_id AND roster_head=NEW.roster_head)
				THEN RAISE(ABORT,'friend roster pin absent') END;
			UPDATE relay_friend_decision_evidence_budget SET used_bytes=used_bytes+length(NEW.device_key)+512
			WHERE relay_id=NEW.relay_id AND generation_id=NEW.generation_id
			AND max_bytes-used_bytes>=length(NEW.device_key)+512;
			SELECT CASE WHEN changes()!=1 THEN RAISE(ABORT,'friend evidence capacity') END;
		END`,
		`CREATE TRIGGER main.relay_friend_lineage_charge AFTER INSERT ON main.relay_friend_decision_lineage BEGIN
			UPDATE relay_friend_decision_evidence_budget SET used_bytes=used_bytes+
				length(NEW.intent_json)+length(NEW.requester_ack_json)+length(NEW.confirmation_json)+512
			WHERE relay_id=NEW.relay_id AND generation_id=NEW.generation_id
			AND max_bytes-used_bytes>=
				length(NEW.intent_json)+length(NEW.requester_ack_json)+length(NEW.confirmation_json)+512;
			SELECT CASE WHEN changes()!=1 THEN RAISE(ABORT,'friend evidence capacity') END;
		END`,
	} {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}
