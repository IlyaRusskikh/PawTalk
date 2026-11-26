package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func testRelayAdmissionPolicy(capacity relaypolicy.Capacity) relaypolicy.AdmissionPolicy {
	return relaypolicy.AdmissionPolicy{Capacity: capacity, Grants: relaypolicy.GrantLimits{
		ActivePerProfile: 16, ActivePerIssuer: 32, StoredRecords: 1024, MaxLifetime: 24 * time.Hour,
	}}
}

func TestMembershipBanRevokesRelayGrantBasesForLinkedMembers(t *testing.T) {
	store := testMembershipStore(t)
	ctx := t.Context()
	admin := bootstrapTestServer(t, store, newTestMemberSigner(1))
	root := activateTestMember(t, store, newTestMemberSigner(2), "member")
	linked := activateTestMember(t, store, newTestMemberSigner(3), "member")
	now := store.now()
	if _, err := store.db.ExecContext(ctx,
		"INSERT INTO profile_bindings(source_profile_id,target_profile_id,created_at) VALUES(?,?,?)",
		linked.ProfileID, root.ProfileID, now.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, "UPDATE memberships SET state='linked' WHERE profile_id=?", linked.ProfileID); err != nil {
		t.Fatal(err)
	}

	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := relaypolicy.EnsureSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4, ReservedMembers: 3})
	expires := now.Add(time.Hour)
	for _, subject := range []struct{ community, relay string }{
		{root.ProfileID, "relay-root"},
		{linked.ProfileID, "relay-linked"},
	} {
		err = relaypolicy.IssueCommunityGrant(ctx, tx, now, policy, 2, subject.community, relaypolicy.GrantRequest{
			ID: subject.relay + "-member", ProfileID: subject.relay, Source: relaypolicy.MembershipGrant,
			MembershipIncarnation: subject.relay + "-incarnation", ExpiresAt: expires,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, profile := range []string{"relay-existing-external", "relay-linked"} {
		if err := relaypolicy.IssueGrant(ctx, tx, now, policy, relaypolicy.GrantRequest{
			ID: profile + "-independent", ProfileID: profile, Source: relaypolicy.OperatorGrant, ExpiresAt: expires,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	fence := store.relayEffectFence()
	clock := store.now
	reads := 0
	store.now = func() time.Time {
		reads++
		if fence.TryLock() {
			fence.Unlock()
			t.Error("Community ban read the transaction clock without the Relay authority lock")
		}
		return clock()
	}
	err = store.ban(ctx, admin.Token, root.ProfileID, strings.Repeat("b", 32), nil, "Synthetic test")
	store.now = clock
	if err != nil {
		t.Fatal(err)
	}
	if reads == 0 {
		t.Fatal("Community ban did not exercise the fenced transaction")
	}
	if !fence.TryLock() {
		t.Fatal("Community ban retained the Relay authority lock after commit")
	}
	fence.Unlock()
	afterBan, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer afterBan.Rollback()
	for profile, want := range map[string]relaypolicy.Tier{
		"relay-root": relaypolicy.NoAccess, "relay-linked": relaypolicy.ExternalAccess,
		"relay-existing-external": relaypolicy.ExternalAccess,
	} {
		got, err := relaypolicy.TierAt(ctx, afterBan, store.now(), profile)
		if err != nil || got != want {
			t.Fatalf("%s tier = %v, %v; want %v", profile, got, err, want)
		}
	}
	err = relaypolicy.IssueGrant(ctx, afterBan, store.now(), policy, relaypolicy.GrantRequest{
		ID: "new-external-grant", ProfileID: "new-external", Source: relaypolicy.OperatorGrant, ExpiresAt: expires,
	})
	if !errors.Is(err, relaypolicy.ErrExternalLimit) {
		t.Fatalf("over-limit external admission = %v", err)
	}
}
