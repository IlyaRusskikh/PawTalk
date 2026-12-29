//go:build linux || windows

package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"

	"pawtalk/server/internal/access"
)

func TestCommunityDisclosureGuardTracksInviteWithoutBlockingCommunity(t *testing.T) {
	for _, deny := range []bool{false, true} {
		name := "host prepared"
		if deny {
			name = "host unavailable"
		}
		t.Run(name, func(t *testing.T) {
			fixture := newProtectedRelayEnrollmentTestFixture(t)
			ctx := t.Context()
			store := fixture.runtime.store
			scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: fixture.runtime.serverID,
				CutoverDigest: fixture.runtime.cutoverDigest, RelayID: fixture.scope.RelayID,
				GenerationID: fixture.scope.GenerationID}
			genesis := relayCommunityAuthorityHead{Sequence: 1, OperationID: strings.Repeat("a", 64)}
			tx, err := store.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := ensureCommunityDisclosureHeadSchema(ctx, tx); err != nil {
				t.Fatal(err)
			}
			genesis.AuthorityDigest, err = communityDisclosureAuthorityDigest(ctx, tx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO community_disclosure_authority
				(id,project,server_id,cutover_digest,relay_id,generation_id,sequence,operation_id,authority_digest)
				VALUES(1,?,?,?,?,?,?,?,?)`, scope.Project, scope.ServerID, scope.CutoverDigest,
				scope.RelayID, scope.GenerationID, genesis.Sequence, genesis.OperationID, genesis.AuthorityDigest); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			prepares, finalizes := 0, 0
			guard, err := newCommunityDisclosureLedgerGuard(scope, genesis,
				func(_ context.Context, predecessor relayCommunityAuthorityHead, next int64, operation string) error {
					prepares++
					if predecessor != genesis || next != 2 || !validHexID(operation, 64) {
						t.Fatal("incorrect Host PREPARE")
					}
					if deny {
						return errors.New("Host unavailable")
					}
					return nil
				},
				func(_ context.Context, predecessor, successor relayCommunityAuthorityHead) error {
					finalizes++
					if predecessor != genesis || successor.Sequence != 2 || successor.AuthorityDigest == genesis.AuthorityDigest {
						t.Fatal("incorrect Host FINALIZE")
					}
					return nil
				})
			if err != nil {
				t.Fatal(err)
			}
			unregister, err := access.RegisterDisclosureCommitGuard(store.db, guard)
			if err != nil {
				t.Fatal(err)
			}
			defer unregister()
			policy, err := access.ReadPolicyHead(ctx, store.db, nil)
			if err != nil {
				t.Fatal(err)
			}
			capability := newTestMemberSigner(86).device
			invite := access.InviteCreate{ID: strings.Repeat("b", 32), TokenHash: publicKeyID(capability.Public().(ed25519.PublicKey)), PolicyDigest: policy.Digest}
			actor := access.Principal{ProfileID: fixture.member.ProfileID, DeviceID: fixture.member.DeviceID}
			frame, err := protectedInvitationFrame(fixture.runtime.serverID, actor, invite, 1)
			if err != nil {
				t.Fatal(err)
			}
			invite.Signature = ed25519.Sign(fixture.communityKey.device, frame)
			writer := access.NewStoreWithClock(store.db, store.now)
			if _, err := writer.CreateInvite(ctx, store.protectedSession(fixture.member.Token), verifyProtectedInvitation, invite); err != nil {
				t.Fatalf("ordinary Community invite must commit: %v", err)
			}
			if prepares != 1 || finalizes != map[bool]int{false: 1, true: 0}[deny] {
				t.Fatalf("prepares=%d finalizes=%d", prepares, finalizes)
			}
			current, err := store.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer current.Rollback()
			head, err := readCommunityDisclosureHead(ctx, current, scope, !deny)
			if err != nil || head.Sequence != map[bool]int64{false: 2, true: 1}[deny] {
				t.Fatalf("head=%+v err=%v", head, err)
			}
			if !deny && guard.dirty || deny && !guard.dirty {
				t.Fatalf("dirty=%v", guard.dirty)
			}
		})
	}
}
