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

func TestCommunityDisclosureGuardTracksProtectedAndMembershipWriters(t *testing.T) {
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
				(id,project,server_id,cutover_digest,relay_id,generation_id,sequence,operation_id,authority_digest,mutation_serial)
				VALUES(1,?,?,?,?,?,?,?,?,0)`, scope.Project, scope.ServerID, scope.CutoverDigest,
				scope.RelayID, scope.GenerationID, genesis.Sequence, genesis.OperationID, genesis.AuthorityDigest); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			prepares, finalizes, closures := 0, 0, 0
			guard, err := newCommunityDisclosureLedgerGuard(scope, genesis, 0,
				func(_ context.Context, predecessor relayCommunityAuthorityHead, next int64, operation string) error {
					prepares++
					if closures != prepares {
						t.Fatal("old capacity OPEN was not closed before Community Host PREPARE")
					}
					if predecessor.Sequence != int64(prepares) || next != predecessor.Sequence+1 || !validHexID(operation, 64) ||
						(prepares == 1 && predecessor != genesis) {
						t.Fatal("incorrect Host PREPARE")
					}
					if deny {
						return errors.New("Host unavailable")
					}
					return nil
				},
				func(_ context.Context, predecessor, successor relayCommunityAuthorityHead) error {
					finalizes++
					if successor.Sequence != predecessor.Sequence+1 || successor.AuthorityDigest == predecessor.AuthorityDigest ||
						(finalizes == 1 && predecessor != genesis) {
						t.Fatal("incorrect Host FINALIZE")
					}
					return nil
				})
			if err != nil {
				t.Fatal(err)
			}
			guard.closeCapacityAdmission = func() { closures++ }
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
			if err := current.Rollback(); err != nil {
				t.Fatal(err)
			}
			if deny {
				return
			}
			// A guest admission changes eligibility without advancing the
			// signed policy revision. It must still advance the Host head.
			guestKey := newTestMemberSigner(91)
			claim := access.InviteRedeem{InviteID: invite.ID, OperationID: strings.Repeat("c", 32), Nickname: "Guest",
				InvitePublicKey:  b64.EncodeToString(capability.Public().(ed25519.PublicKey)),
				ProfilePublicKey: b64.EncodeToString(guestKey.root.Public().(ed25519.PublicKey)),
				DevicePublicKey:  b64.EncodeToString(guestKey.device.Public().(ed25519.PublicKey)),
				AgreementKey:     testRecipientKey(t, 91)}
			claimFrame, err := protectedInviteRedemptionFrame(fixture.runtime.serverID, fixture.runtime.cutoverDigest, claim)
			if err != nil {
				t.Fatal(err)
			}
			claim.InviteSignature = b64.EncodeToString(ed25519.Sign(capability, claimFrame))
			claim.ProfileSignature = b64.EncodeToString(ed25519.Sign(guestKey.root, claimFrame))
			claim.DeviceSignature = b64.EncodeToString(ed25519.Sign(guestKey.device, claimFrame))
			if _, err := writer.RedeemInvite(ctx, claim, fixture.runtime.verifyInviteApplicant,
				verifyProtectedInvitationSignature, verifyProtectedPolicyDraft, nil); err != nil {
				t.Fatal(err)
			}
			if prepares != 2 || finalizes != 2 || guard.expected.Sequence != 3 || guard.dirty {
				t.Fatalf("guest admission escaped Host: prepares=%d finalizes=%d expected=%+v dirty=%v",
					prepares, finalizes, guard.expected, guard.dirty)
			}
			// The legacy membershipStore commit adapter shares the same guard.
			legacyTx, err := store.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer legacyTx.Rollback()
			if _, err := legacyTx.ExecContext(ctx, `INSERT INTO relay_admission_profile_bans
				(profile_id,banned,revision,changed_at_ms) VALUES(?,1,1,?)`, fixture.member.ProfileID, fixture.clock.UnixMilli()); err != nil {
				t.Fatal(err)
			}
			if err := store.commit(ctx, legacyTx); err != nil {
				t.Fatal(err)
			}
			if prepares != 3 || finalizes != 3 || guard.expected.Sequence != 4 || guard.dirty {
				t.Fatalf("membership transition: prepares=%d finalizes=%d expected=%+v dirty=%v",
					prepares, finalizes, guard.expected, guard.dirty)
			}
			noChange, err := store.begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer noChange.Rollback()
			if _, err := noChange.ExecContext(ctx, `UPDATE relay_admission_profile_bans SET banned=1 WHERE profile_id=?`, fixture.member.ProfileID); err != nil {
				t.Fatal(err)
			}
			if err := store.commit(ctx, noChange); err != nil {
				t.Fatal(err)
			}
			if prepares != 3 || finalizes != 3 || guard.expectedSerial <= 0 || guard.dirty {
				t.Fatal("marker-only commit incorrectly requested Host transition")
			}
			// A durable consent and its later revocation each require an
			// independent Host PREPARE/FINALIZE before a card can use them.
			consentTx, err := store.begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			owner, peer, community := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
			if _, err := consentTx.ExecContext(ctx, `INSERT INTO community_disclosure_consents
				(relay_id,generation_id,owner_friends_profile_id,peer_friends_profile_id,community_profile_id,purpose,revision,state,
				friends_device_id,friends_roster_head,grant_id,community_device_id,action_digest,updated_at_ms)
				VALUES(?,?,?,?,?,?,1,'active',?,?,?,?,?,?)`, scope.RelayID, scope.GenerationID,
				owner, peer, community, relaySharedCommunityPurpose,
				strings.Repeat("d", 64), strings.Repeat("e", 64), "grant", strings.Repeat("f", 64),
				strings.Repeat("1", 64), fixture.clock.UnixMilli()); err != nil {
				_ = consentTx.Rollback()
				t.Fatal(err)
			}
			if err := store.commit(ctx, consentTx); err != nil {
				t.Fatal(err)
			}
			if prepares != 4 || finalizes != 4 || guard.expected.Sequence != 5 || guard.dirty {
				t.Fatal("consent creation escaped Host transition")
			}
			revokeTx, err := store.begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := revokeTx.ExecContext(ctx, `UPDATE community_disclosure_consents SET revision=2,state='revoked'
				WHERE owner_friends_profile_id=?`, owner); err != nil {
				_ = revokeTx.Rollback()
				t.Fatal(err)
			}
			if err := store.commit(ctx, revokeTx); err != nil {
				t.Fatal(err)
			}
			if prepares != 5 || finalizes != 5 || guard.expected.Sequence != 6 || guard.dirty {
				t.Fatal("consent revocation escaped Host transition")
			}
			// Simulate a missed direct writer and a later normal writer that
			// restores the same bytes. The earlier unobserved transition must
			// never be laundered into a fresh Host head.
			if _, err := store.db.ExecContext(ctx, `UPDATE relay_admission_profile_bans SET banned=0 WHERE profile_id=?`, fixture.member.ProfileID); err != nil {
				t.Fatal(err)
			}
			followup, err := store.begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer followup.Rollback()
			if _, err := followup.ExecContext(ctx, `UPDATE relay_admission_profile_bans SET banned=1 WHERE profile_id=?`, fixture.member.ProfileID); err != nil {
				t.Fatal(err)
			}
			if err := store.commit(ctx, followup); err != nil {
				t.Fatalf("ordinary Community write after an unobserved transition: %v", err)
			}
			if prepares != 5 || finalizes != 5 || !guard.dirty {
				t.Fatalf("unobserved transition was laundered: prepares=%d finalizes=%d dirty=%v",
					prepares, finalizes, guard.dirty)
			}
		})
	}
}
