package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayDenyPolicyStoppedRestoreSeedsOnlyTheVerifiedHostProjection(t *testing.T) {
	plan := testRelayDenyPolicyPlan()
	// The selected archive predates the independent Host authority. Only its
	// local scope is used for retirement, never as the deny list or permit.
	archiveScope := plan.Previous
	archiveScope.GenerationID = strings.Repeat("9", 64)
	room := newRelayResetTestFixture(t, newRelayRosterTestFixture(t, archiveScope))
	community := bootstrapTestServer(t, room.store, newTestMemberSigner(1))
	archiveHead := room.seedOldAuthority(t, community.Access.ProfileID)
	target := room.successor
	target.scope = relaypolicy.FriendCodeScope{RelayID: plan.Binding.RelayID, GenerationID: plan.Binding.Generation}
	encoded, digest := testRelayDenyPolicyRows(t, 19)
	rows := make([]relayDenyPolicyRow, 0, len(encoded))
	for i := 1; i <= len(encoded); i++ {
		rows = append(rows, relayDenyPolicyRow{ProfileID: fmt.Sprintf("%064x", i), Banned: i%2 == 0,
			Revision: int64(i), ChangedAtMS: int64(1000 + i)})
	}
	plan.PolicyDigest = digest
	approved, err := planRelayDenyPolicyGenesis(t.Context(), target.scope, plan.Head.Operation, digest, rows)
	if err != nil {
		t.Fatal(err)
	}
	plan.Head = approved
	projection := actualResetWorkerDenyProjection(t, plan, encoded)
	source, err := target.inspectRestoredDenyPolicyResetSource(t.Context(), plan, projection)
	if err != nil || source != (relayResetSource{scope: archiveScope, found: true}) {
		t.Fatalf("selected imported scope could not be retired: %#v, %v", source, err)
	}

	unverified := projection
	unverified.rows = nil
	if err := target.resetGenerationWithDenyPolicyPermit(t.Context(), plan, &source, t.Context().Err,
		unverified); !errors.Is(err, errRelayDenyPolicyWire) {
		t.Fatalf("missing projection fell back to an archive or empty seed: %v", err)
	}
	wrongWorker := plan
	wrongWorker.WorkerNonce = strings.Repeat("0", 64)
	if err := target.resetGenerationWithDenyPolicyPermit(t.Context(), wrongWorker, &source, t.Context().Err,
		projection); !errors.Is(err, errRelayDenyPolicyWire) {
		t.Fatalf("a separately scoped worker reused another permit's rows: %v", err)
	}
	if err := target.resetGenerationWithPermit(t.Context(), plan.Previous, approved, &source,
		t.Context().Err); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("legacy reset accepted policy-aware genesis: %v", err)
	}
	denied := errors.New("fixture permit expired before committing the restore")
	var permitChecks int
	expire := func() error {
		permitChecks++
		if permitChecks == 4 {
			return denied
		}
		return nil
	}
	if err := target.resetGenerationWithDenyPolicyPermit(t.Context(), plan, &source, expire,
		projection); !errors.Is(err, denied) {
		t.Fatalf("expired permit did not roll back the completed SQL changes: %v", err)
	}
	old := room.tx(t)
	if head, err := room.previous.current(t.Context(), old); err != nil || head != archiveHead {
		t.Fatalf("permit failure modified the archive: %#v, %v", head, err)
	}
	if err := old.Rollback(); err != nil {
		t.Fatal(err)
	}

	if err := target.resetGenerationWithDenyPolicyPermit(t.Context(), plan, &source, t.Context().Err,
		projection); err != nil {
		t.Fatal(err)
	}
	expectedTarget := relayResetSource{scope: target.scope, found: true, committed: true}
	if got, err := target.inspectRestoredDenyPolicyResetSource(t.Context(), plan, projection); err != nil || got != expectedTarget {
		t.Fatalf("exact committed target was not recognized: %#v, %v", got, err)
	}
	if err := target.resetGenerationWithDenyPolicyPermit(t.Context(), plan, nil, t.Context().Err,
		projection); err != nil {
		t.Fatalf("same exact committed target was not safe to revisit: %v", err)
	}
	tx := room.tx(t)
	defer tx.Rollback()
	member, err := room.store.sessionIdentity(t.Context(), tx, community.Token)
	if err != nil || member.ProfileID != community.Access.ProfileID || member.DeviceID != community.Access.DeviceID ||
		member.SessionID != community.Access.SessionID {
		t.Fatalf("the existing Community session changed: %v", err)
	}
	for _, row := range []relayDenyPolicyRow{rows[0], rows[1], rows[len(rows)-1]} {
		ban, err := relaypolicy.ReadProfileBan(t.Context(), tx, row.ProfileID)
		if err != nil || ban != (relaypolicy.ProfileBan{Banned: row.Banned, Revision: row.Revision}) {
			t.Fatalf("ban or lift revision did not survive: %#v, %v", ban, err)
		}
	}
	if ban, err := relaypolicy.ReadProfileBan(t.Context(), tx, strings.Repeat("3", 64)); err != nil || ban.Revision != 0 {
		t.Fatalf("archive ban was promoted into the new generation: %#v, %v", ban, err)
	}
	policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
	grant := relaypolicy.GrantRequest{ID: "fresh-generation-grant", ProfileID: rows[1].ProfileID,
		Source: relaypolicy.OperatorGrant, ExpiresAt: room.now.Add(time.Hour)}
	if err := relaypolicy.IssueGrant(t.Context(), tx, room.now, policy, grant); !errors.Is(err, relaypolicy.ErrRelayProfileBanned) {
		t.Fatalf("seeded deny did not protect actual grant issuance: %v", err)
	}
	grant.ProfileID = rows[0].ProfileID
	if err := relaypolicy.IssueGrant(t.Context(), tx, room.now, policy, grant); err != nil {
		t.Fatalf("verified lift did not permit a fresh grant: %v", err)
	}
}

func actualResetWorkerDenyProjection(t *testing.T, plan relayDenyPolicyResetPlan, rows [][]any) verifiedRelayDenyPolicyProjection {
	t.Helper()
	secret := [32]byte{4, 5}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	wire, wait := openManagerDenyPolicyResetWorker(t, ctx, plan, secret, rows, "issued")
	defer wait()
	ready, err := wire.read(ctx)
	if err != nil || !bytes.Equal(ready, []byte(`{"ready":true}`)) {
		t.Fatalf("issued Manager worker did not authenticate readiness: %q, %v", ready, err)
	}
	result, err := readRelayDenyPolicyProjection(ctx, plan, secret, max(1, len(rows)), time.Now,
		func(ctx context.Context, payload []byte) ([]byte, error) {
			var frame relayResetWorkerFrame
			if err := json.Unmarshal(payload, &frame); err != nil {
				return nil, err
			}
			if err := wire.write(ctx, frame); err != nil {
				return nil, err
			}
			return wire.read(ctx)
		})
	if err != nil {
		t.Fatal(err)
	}
	return result
}
