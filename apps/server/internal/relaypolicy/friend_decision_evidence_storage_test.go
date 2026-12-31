package relaypolicy

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

// Synthetic storage sizing only; no signed decision or Host authorization is
// proved by this fixture. Run with -v to record file and WAL deltas.
func TestFriendDecisionEvidenceSQLiteStorageMeasurement(t *testing.T) {
	for _, scenario := range []struct {
		name, holders, evidenceBytes, rosterBytes string
		count, evidenceLimit, proofLimit          int
	}{
		{name: "one-holder", count: 1, evidenceLimit: 2048, proofLimit: 1024},
		{name: "seventeen-max", count: 17, evidenceLimit: 32768, proofLimit: 8192},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "evidence.db")
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			db.SetMaxOpenConns(1)
			for _, pragma := range []string{"PRAGMA journal_mode=WAL", "PRAGMA synchronous=FULL", "PRAGMA foreign_keys=ON"} {
				if _, err := db.ExecContext(ctx, pragma); err != nil {
					t.Fatal(err)
				}
			}
			scope := FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := InstallFriendDecisionEventFenceSchema(ctx, tx); err != nil {
				t.Fatal(err)
			}
			if err := InstallFriendDecisionRosterPinsSchema(ctx, tx); err != nil {
				t.Fatal(err)
			}
			if err := InstallFriendDecisionHeadSchema(ctx, tx); err != nil {
				t.Fatal(err)
			}
			if err := InstallFriendDecisionLineageSchema(ctx, tx); err != nil {
				t.Fatal(err)
			}
			if err := InstallFriendDecisionEvidenceBudget(ctx, tx, scope,
				DeviceMailboxBudgetSplitApproval{AuthorityEvidenceBytes: 1 << 20,
					DecisionDigest: strings.Repeat("c", 64)}); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if _, err := db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
				t.Fatal(err)
			}
			baseline := fileBytes(t, path)
			holders := make([]friendDecisionFenceStoredHolder, scenario.count)
			for i := range holders {
				holders[i] = friendDecisionFenceStoredHolder{DeviceID: fmt.Sprintf("%064x", i+1),
					DeviceKey: strings.Repeat("K", 43), Receipt: json.RawMessage("null")}
			}
			evidence := friendDecisionFenceStoredEvidence{Version: 1,
				DecisionChain: json.RawMessage(`{"version":1}`), Holders: holders}
			evidence.RequesterCommitment = json.RawMessage(`{"pad":""}`)
			base, _ := json.Marshal(evidence)
			if len(base) >= scenario.evidenceLimit {
				t.Fatal("oversized base")
			}
			padding := strings.Repeat("x", scenario.evidenceLimit-len(base))
			evidence.RequesterCommitment, _ = json.Marshal(map[string]string{"pad": padding})
			raw, err := json.Marshal(evidence)
			if err != nil || len(raw) != scenario.evidenceLimit {
				t.Fatal("incorrect evidence length", len(raw), err)
			}
			fence := FriendDecisionEventFence{RequesterID: strings.Repeat("1", 64), RequestID: strings.Repeat("2", 64),
				EventDigest: strings.Repeat("3", 64), RequesterDeviceID: strings.Repeat("4", 64),
				RecipientID: strings.Repeat("5", 64), RequestDigest: strings.Repeat("6", 64),
				DecisionHeadDigest: strings.Repeat("7", 64), DecisionOriginProtocol: 6,
				DecisionEpoch: 1, AudienceDigest: strings.Repeat("8", 64), ScopeDigest: strings.Repeat("9", 64),
				AudienceCount: scenario.count, Phase: "PENDING", ReceiptsRoot: EmptyFriendDecisionEventReceiptsRoot,
				EvidenceJSON: string(raw)}
			tx, err = db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if err := InsertFriendDecisionEventFence(ctx, tx, scope, fence); err != nil {
				t.Fatal(err)
			}
			proofPad := strings.Repeat("x", scenario.proofLimit-len(`{"pad":""}`))
			proof := `{"pad":"` + proofPad + `"}`
			for i, holder := range holders {
				pin := FriendDecisionRosterPin{RequesterID: fence.RequesterID, RequestID: fence.RequestID,
					EventDigest: fence.EventDigest, ProfileID: fence.RecipientID,
					DeviceID: holder.DeviceID, DeviceKey: holder.DeviceKey,
					RosterHead: fmt.Sprintf("%064x", i+101), RosterProofJSON: proof,
					OriginProtocol: 6, DecisionEpoch: i + 1}
				if err := InsertFriendDecisionRosterPin(ctx, tx, scope, pin); err != nil {
					t.Fatal(err)
				}
			}
			requesterPin := FriendDecisionRosterPin{RequesterID: fence.RequesterID,
				RequestID: fence.RequestID, EventDigest: fence.EventDigest,
				ProfileID: fence.RequesterID, DeviceID: fmt.Sprintf("%064x", 999),
				DeviceKey: strings.Repeat("K", 43), RosterHead: fmt.Sprintf("%064x", 999),
				RosterProofJSON: proof, OriginProtocol: 6, DecisionEpoch: 1}
			if err := InsertFriendDecisionRosterPin(ctx, tx, scope, requesterPin); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			wal := fileBytes(t, path+"-wal")
			if _, err := db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
				t.Fatal(err)
			}
			var charged int64
			if err := db.QueryRowContext(ctx, `SELECT used_bytes FROM relay_friend_decision_evidence_budget`).Scan(&charged); err != nil {
				t.Fatal(err)
			}
			t.Logf("holders=%d evidence=%d roster_each=%d logical_charge=%d sqlite_file_delta=%d wal_before_checkpoint=%d",
				scenario.count, len(raw), len(proof), charged, fileBytes(t, path)-baseline, wal)
		})
	}
}

func fileBytes(t *testing.T, path string) int64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Size()
}
