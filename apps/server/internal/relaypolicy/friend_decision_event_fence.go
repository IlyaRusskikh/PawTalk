package relaypolicy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
)

const FriendDecisionEventFenceTable = "relay_friend_decision_event_fences"
const EmptyFriendDecisionEventReceiptsRoot = "829ec6561a66699a9de963798973e143f8431afb42df5c98f631bf941f4c5a3b"

var ErrFriendDecisionEventFenceDenied = errors.New("friend decision event fence denied")

type FriendDecisionEventFence struct {
	RequesterID, RequestID, EventDigest           string
	RequesterDeviceID, RecipientID, RequestDigest string
	DecisionHeadDigest                            string
	DecisionOriginProtocol                        int
	PredecessorHeadDigest                         string
	DecisionEpoch                                 int
	AudienceDigest, ScopeDigest                   string
	AudienceCount                                 int
	Phase, ReceiptsRoot                           string
	ReceiptCount                                  int
	EvidenceJSON                                  string
	CommittedAtMS                                 int64
}

func ReadFriendDecisionEventFence(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	requesterID, requestID, eventDigest string) (FriendDecisionEventFence, error) {
	var fence FriendDecisionEventFence
	if tx == nil || !scope.valid() || !validDecisionHex(requesterID) ||
		!validDecisionHex(requestID) || !validDecisionHex(eventDigest) {
		return fence, ErrFriendDecisionEventFenceDenied
	}
	err := tx.QueryRowContext(ctx, `SELECT requester_device_id,recipient_id,request_digest,
		decision_head_digest,decision_origin_protocol,predecessor_head_digest,
		decision_epoch,audience_digest,scope_digest,audience_count,phase,
		receipts_root,receipt_count,evidence_json,committed_at_ms
		FROM main.relay_friend_decision_event_fences WHERE relay_id=? AND generation_id=?
		AND requester_id=? AND request_id=? AND event_digest=?`, scope.RelayID,
		scope.GenerationID, requesterID, requestID, eventDigest).Scan(
		&fence.RequesterDeviceID, &fence.RecipientID, &fence.RequestDigest,
		&fence.DecisionHeadDigest, &fence.DecisionOriginProtocol,
		&fence.PredecessorHeadDigest, &fence.DecisionEpoch,
		&fence.AudienceDigest, &fence.ScopeDigest, &fence.AudienceCount,
		&fence.Phase, &fence.ReceiptsRoot, &fence.ReceiptCount,
		&fence.EvidenceJSON, &fence.CommittedAtMS)
	fence.RequesterID, fence.RequestID, fence.EventDigest = requesterID, requestID, eventDigest
	if err != nil || !fence.valid(scope) {
		return FriendDecisionEventFence{}, ErrFriendDecisionEventFenceDenied
	}
	return fence, nil
}

func (f FriendDecisionEventFence) valid(scope FriendCodeScope) bool {
	if !scope.valid() || !validDecisionHex(f.RequesterID) || !validDecisionHex(f.RequestID) ||
		!validDecisionHex(f.EventDigest) || !validDecisionHex(f.RequesterDeviceID) ||
		!validDecisionHex(f.RecipientID) || !validDecisionHex(f.RequestDigest) ||
		!validDecisionHex(f.DecisionHeadDigest) || !validDecisionHex(f.AudienceDigest) ||
		!validDecisionHex(f.ScopeDigest) || f.RequesterID == f.RecipientID ||
		(f.DecisionOriginProtocol != 6 && f.DecisionOriginProtocol != 7) ||
		(f.PredecessorHeadDigest != "" && !validDecisionHex(f.PredecessorHeadDigest)) ||
		f.DecisionEpoch < 1 || f.DecisionEpoch > 17 ||
		f.AudienceCount < 1 || f.AudienceCount > 17 || f.ReceiptCount < 0 ||
		f.ReceiptCount > f.AudienceCount || !validDecisionHex(f.ReceiptsRoot) ||
		(f.ReceiptCount == 0 && f.ReceiptsRoot != EmptyFriendDecisionEventReceiptsRoot) ||
		len(f.EvidenceJSON) < 2 || len(f.EvidenceJSON) > 32768 ||
		f.EvidenceJSON[0] != '{' || !json.Valid([]byte(f.EvidenceJSON)) {
		return false
	}
	switch f.Phase {
	case "PENDING":
		return f.CommittedAtMS == 0
	case "COMPLETE":
		return f.ReceiptCount == f.AudienceCount && f.CommittedAtMS > 0
	case "CLOSED":
		return f.CommittedAtMS > 0
	default:
		return false
	}
}

// The caller must already verify requester-signed opaque commitment, exact
// Host head, historical chain, roster and grants. This ledger grants nothing.
func InsertFriendDecisionEventFence(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	f FriendDecisionEventFence) error {
	if tx == nil || !f.valid(scope) || f.Phase != "PENDING" || f.ReceiptCount != 0 ||
		f.ReceiptsRoot != EmptyFriendDecisionEventReceiptsRoot ||
		!friendDecisionFenceEvidenceAppendOnly("", f.EvidenceJSON, f.AudienceCount, 0) ||
		!friendDecisionFenceEvidenceRoot(f.EvidenceJSON, f.ReceiptsRoot) {
		return ErrFriendDecisionEventFenceDenied
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO main.relay_friend_decision_event_fences
		(relay_id,generation_id,requester_id,request_id,event_digest,requester_device_id,
		recipient_id,request_digest,decision_head_digest,decision_origin_protocol,
		predecessor_head_digest,decision_epoch,audience_digest,scope_digest,audience_count,
		phase,receipts_root,receipt_count,evidence_json,committed_at_ms)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, scope.RelayID, scope.GenerationID,
		f.RequesterID, f.RequestID, f.EventDigest, f.RequesterDeviceID, f.RecipientID,
		f.RequestDigest, f.DecisionHeadDigest, f.DecisionOriginProtocol, f.PredecessorHeadDigest,
		f.DecisionEpoch, f.AudienceDigest, f.ScopeDigest, f.AudienceCount, f.Phase,
		f.ReceiptsRoot, f.ReceiptCount, f.EvidenceJSON, f.CommittedAtMS)
	return friendDecisionFenceAffected(result, err)
}

// Monotone CAS retains exact old evidence. A receipt append increases count,
// a complete set can settle PENDING, and either live phase can only close.
func AdvanceFriendDecisionEventFence(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	previous, next FriendDecisionEventFence) error {
	if tx == nil || !previous.valid(scope) || !next.valid(scope) ||
		previous.RequesterID != next.RequesterID || previous.RequestID != next.RequestID ||
		previous.EventDigest != next.EventDigest || previous.RequesterDeviceID != next.RequesterDeviceID ||
		previous.RecipientID != next.RecipientID || previous.RequestDigest != next.RequestDigest ||
		previous.DecisionHeadDigest != next.DecisionHeadDigest ||
		previous.DecisionOriginProtocol != next.DecisionOriginProtocol ||
		previous.PredecessorHeadDigest != next.PredecessorHeadDigest ||
		previous.DecisionEpoch != next.DecisionEpoch || previous.AudienceDigest != next.AudienceDigest ||
		previous.ScopeDigest != next.ScopeDigest || previous.AudienceCount != next.AudienceCount ||
		next.ReceiptCount < previous.ReceiptCount ||
		(previous.Phase == "CLOSED") ||
		(previous.Phase == "COMPLETE" && next.Phase != "CLOSED") ||
		(previous.Phase == "PENDING" && next.Phase == "PENDING" && next.ReceiptCount <= previous.ReceiptCount) ||
		(next.ReceiptCount == previous.ReceiptCount && next.EvidenceJSON != previous.EvidenceJSON) ||
		!friendDecisionFenceEvidenceAppendOnly(previous.EvidenceJSON, next.EvidenceJSON,
			previous.AudienceCount, next.ReceiptCount) ||
		!friendDecisionFenceEvidenceRoot(next.EvidenceJSON, next.ReceiptsRoot) ||
		(next.Phase == "CLOSED" && next.ReceiptCount != previous.ReceiptCount) ||
		(next.Phase != "PENDING" && next.CommittedAtMS <= previous.CommittedAtMS) {
		return ErrFriendDecisionEventFenceDenied
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.relay_friend_decision_event_fences
		SET phase=?,receipts_root=?,receipt_count=?,evidence_json=?,committed_at_ms=?
		WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=? AND event_digest=?
		AND requester_device_id=? AND recipient_id=? AND request_digest=? AND decision_head_digest=?
		AND decision_origin_protocol=? AND predecessor_head_digest=? AND decision_epoch=?
		AND audience_digest=? AND scope_digest=? AND audience_count=?
		AND phase=? AND receipts_root=? AND receipt_count=? AND evidence_json=? AND committed_at_ms=?`,
		next.Phase, next.ReceiptsRoot, next.ReceiptCount, next.EvidenceJSON, next.CommittedAtMS,
		scope.RelayID, scope.GenerationID, previous.RequesterID, previous.RequestID, previous.EventDigest,
		previous.RequesterDeviceID, previous.RecipientID, previous.RequestDigest, previous.DecisionHeadDigest,
		previous.DecisionOriginProtocol, previous.PredecessorHeadDigest, previous.DecisionEpoch,
		previous.AudienceDigest, previous.ScopeDigest, previous.AudienceCount,
		previous.Phase, previous.ReceiptsRoot, previous.ReceiptCount, previous.EvidenceJSON, previous.CommittedAtMS)
	return friendDecisionFenceAffected(result, err)
}

type friendDecisionFenceStoredHolder struct {
	DeviceID  string          `json:"deviceId"`
	DeviceKey string          `json:"deviceKey"`
	Receipt   json.RawMessage `json:"receipt"`
}

type friendDecisionFenceStoredEvidence struct {
	Version             int                               `json:"version"`
	RequesterCommitment json.RawMessage                   `json:"requesterCommitment"`
	DecisionChain       json.RawMessage                   `json:"decisionChain"`
	Holders             []friendDecisionFenceStoredHolder `json:"holders"`
}

// The ledger does not authenticate signatures; its caller must do that before
// the transaction. It does enforce exact immutable evidence and append-only
// receipt bytes so a later valid receipt cannot replace an earlier one.
func friendDecisionFenceEvidenceAppendOnly(before, after string, audienceCount, receiptCount int) bool {
	var next friendDecisionFenceStoredEvidence
	if json.Unmarshal([]byte(after), &next) != nil || next.Version != 1 ||
		len(next.Holders) != audienceCount || len(next.RequesterCommitment) < 2 ||
		len(next.DecisionChain) < 2 {
		return false
	}
	encoded, err := json.Marshal(next)
	if err != nil || string(encoded) != after {
		return false
	}
	count := 0
	for index, holder := range next.Holders {
		if !validDecisionHex(holder.DeviceID) || holder.DeviceKey == "" ||
			(index > 0 && holder.DeviceID <= next.Holders[index-1].DeviceID) ||
			len(holder.Receipt) == 0 {
			return false
		}
		if !bytes.Equal(holder.Receipt, []byte("null")) {
			count++
		}
	}
	if count != receiptCount {
		return false
	}
	if before == "" {
		return true
	}
	var old friendDecisionFenceStoredEvidence
	if json.Unmarshal([]byte(before), &old) != nil || old.Version != next.Version ||
		!bytes.Equal(old.RequesterCommitment, next.RequesterCommitment) ||
		!bytes.Equal(old.DecisionChain, next.DecisionChain) || len(old.Holders) != len(next.Holders) {
		return false
	}
	for i, holder := range next.Holders {
		prior := old.Holders[i]
		if prior.DeviceID != holder.DeviceID || prior.DeviceKey != holder.DeviceKey ||
			(len(prior.Receipt) > 0 && !bytes.Equal(prior.Receipt, []byte("null")) &&
				!bytes.Equal(prior.Receipt, holder.Receipt)) {
			return false
		}
	}
	return true
}

func friendDecisionFenceEvidenceRoot(raw, expected string) bool {
	var evidence friendDecisionFenceStoredEvidence
	if json.Unmarshal([]byte(raw), &evidence) != nil {
		return false
	}
	receipts := make([]json.RawMessage, 0, len(evidence.Holders))
	for _, holder := range evidence.Holders {
		if !bytes.Equal(holder.Receipt, []byte("null")) {
			receipts = append(receipts, holder.Receipt)
		}
	}
	canonical, err := json.Marshal(receipts)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(append([]byte("pawtalk-friends-preaccept-event-fence-partial-receipts-v1\x00"), canonical...))
	return hex.EncodeToString(sum[:]) == expected
}

func friendDecisionFenceAffected(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrFriendDecisionEventFenceDenied
	}
	return nil
}

// F7 keeps opaque pre-accept event progress in the authority projection. It
// stores no event kind or E2EE plaintext. Rows remain within the generation
// through terminal closure and are removed only by a protected reset.
func InstallFriendDecisionEventFenceSchema(ctx context.Context, tx *sql.Tx) error {
	if tx == nil {
		return ErrUnsupportedSchema
	}
	_, err := tx.ExecContext(ctx, `CREATE TABLE main.relay_friend_decision_event_fences (
		relay_id TEXT NOT NULL, generation_id TEXT NOT NULL,
		requester_id TEXT NOT NULL, request_id TEXT NOT NULL, event_digest TEXT NOT NULL,
		requester_device_id TEXT NOT NULL, recipient_id TEXT NOT NULL,
		request_digest TEXT NOT NULL, decision_head_digest TEXT NOT NULL,
		decision_origin_protocol INTEGER NOT NULL CHECK (decision_origin_protocol IN (6,7)),
		predecessor_head_digest TEXT NOT NULL DEFAULT '',
		decision_epoch INTEGER NOT NULL CHECK (decision_epoch >= 0 AND decision_epoch <= 17),
		audience_digest TEXT NOT NULL, scope_digest TEXT NOT NULL,
		audience_count INTEGER NOT NULL CHECK (audience_count >= 1 AND audience_count <= 17),
		phase TEXT NOT NULL CHECK (phase IN ('PENDING','COMPLETE','CLOSED')),
		receipts_root TEXT NOT NULL,
		receipt_count INTEGER NOT NULL DEFAULT 0 CHECK (receipt_count >= 0 AND receipt_count <= 17),
		evidence_json TEXT NOT NULL DEFAULT '[]' CHECK (length(evidence_json) <= 32768 AND json_valid(evidence_json)),
		committed_at_ms INTEGER NOT NULL DEFAULT 0 CHECK (committed_at_ms >= 0),
		PRIMARY KEY (relay_id,generation_id,requester_id,request_id,event_digest),
		CHECK (length(requester_id)=64 AND length(request_id)=64 AND length(event_digest)=64
			AND length(requester_device_id)=64 AND length(recipient_id)=64 AND length(request_digest)=64
			AND length(decision_head_digest)=64 AND length(predecessor_head_digest) IN (0,64)
			AND length(audience_digest)=64 AND length(scope_digest)=64),
		CHECK ((phase='PENDING') = (committed_at_ms=0)),
		CHECK (length(receipts_root)=64),
		CHECK (receipt_count <= audience_count),
		CHECK (phase!='COMPLETE' OR receipt_count=audience_count)
	) STRICT, WITHOUT ROWID`)
	return err
}
