package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayDenyPolicyRestartAfterSQLiteCommitRegeneratesOnlySeededProof(t *testing.T) {
	plan := testRelayDenyPolicyPlan()
	room := newRelayResetTestFixture(t, newRelayRosterTestFixture(t, plan.Previous))
	community := bootstrapTestServer(t, room.store, newTestMemberSigner(1))
	plan.PreviousHead = room.seedOldAuthority(t, community.Access.ProfileID)
	target := room.successor
	target.scope = relaypolicy.FriendCodeScope{RelayID: plan.Binding.RelayID, GenerationID: plan.Binding.Generation}
	encoded, digest := testRelayDenyPolicyRows(t, 19)
	plan.PolicyDigest = digest
	rows := make([]relayDenyPolicyRow, 0, len(encoded))
	for i := 1; i <= len(encoded); i++ {
		rows = append(rows, relayDenyPolicyRow{ProfileID: fmt.Sprintf("%064x", i),
			Banned: i%2 == 0, Revision: int64(i), ChangedAtMS: int64(1000 + i)})
	}
	var err error
	plan.Head, err = planRelayDenyPolicyGenesis(t.Context(), target.scope, plan.Head.Operation, digest, rows)
	if err != nil {
		t.Fatal(err)
	}
	projection := actualResetWorkerDenyProjection(t, plan, encoded)
	if err := target.resetGenerationWithDenyPolicyPermit(t.Context(), plan, nil, t.Context().Err, projection); err != nil {
		t.Fatal("simulate first worker SQL commit before its seeded receipt", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	secret := [32]byte{4, 5}
	wire, config, root, wait := startManagerDenyPolicyResetWorker(t, ctx, plan, secret, encoded, "ready", "commit")
	if source, err := target.stoppedDenyPolicySource(ctx, config, plan); err != nil || source != nil {
		t.Fatalf("already committed target refused before isolation: %#v %v", source, err)
	}
	if err := wire.commitDenyPolicyReset(ctx, target, config, plan, secret, nil, time.Now); err != nil {
		t.Fatal("exact committed target did not regenerate seeded proof", err)
	}
	if err := wait(); err != nil {
		t.Fatal(err)
	}
	proveStoppedDenyPolicyCommitState(t, root, plan, true, true)
	tx := room.tx(t)
	if head, err := target.current(ctx, tx); err != nil || head != plan.Head {
		t.Fatalf("retry changed committed target: %#v %v", head, err)
	}
	ban, err := relaypolicy.ReadProfileBan(ctx, tx, rows[1].ProfileID)
	if err != nil || ban != (relaypolicy.ProfileBan{Banned: true, Revision: 2}) {
		t.Fatalf("retry changed verified deny policy: %#v %v", ban, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	wrongRows := make([][]any, len(encoded))
	for i, row := range encoded {
		wrongRows[i] = append([]any(nil), row...)
	}
	wrongRows[1][1] = false
	wrongJSON, err := json.Marshal(wrongRows)
	if err != nil {
		t.Fatal(err)
	}
	wrongDigest := sha256.Sum256(wrongJSON)
	wrong := plan
	wrong.PolicyDigest = hex.EncodeToString(wrongDigest[:])
	wrongParsed := append([]relayDenyPolicyRow(nil), rows...)
	wrongParsed[1].Banned = false
	wrong.Head, err = planRelayDenyPolicyGenesis(ctx, target.scope, plan.Head.Operation, wrong.PolicyDigest, wrongParsed)
	if err != nil {
		t.Fatal(err)
	}
	wire, config, _, wait = startManagerDenyPolicyResetWorker(t, ctx, wrong, secret, wrongRows, "ready", "commit")
	if source, err := target.stoppedDenyPolicySource(ctx, config, wrong); err != nil || source != nil {
		t.Fatalf("scope probe incorrectly accepted or rejected before exact projection: %#v %v", source, err)
	}
	if err := wire.commitDenyPolicyReset(ctx, target, config, wrong, secret, nil, time.Now); err == nil {
		t.Fatal("foreign protected projection reseeded committed SQLite")
	}
	_ = wait()
	unchanged := room.tx(t)
	defer unchanged.Rollback()
	if head, err := target.current(ctx, unchanged); err != nil || head != plan.Head {
		t.Fatalf("foreign retry changed exact target: %#v %v", head, err)
	}
}
