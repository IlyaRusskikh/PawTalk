//go:build linux || windows

package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/access"
	"pawtalk/server/internal/relaypolicy"
)

func TestCommonCommunityTwoCurrentMembersAndRevocation(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx := t.Context()
	store := fixture.runtime.store
	// Production installs this table under guarded Host genesis. The projection
	// fixture needs that schema before measuring authority-bearing changes.
	schemaTx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureCommunityDisclosureHeadSchema(ctx, schemaTx); err != nil {
		_ = schemaTx.Rollback()
		t.Fatal(err)
	}
	if err := schemaTx.Commit(); err != nil {
		t.Fatal(err)
	}
	owner := fixture.member
	guestKey := newTestMemberSigner(72)
	capability := newTestMemberSigner(73).device
	policy, err := access.ReadPolicyHead(ctx, store.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	projection := func() string {
		t.Helper()
		tx, err := store.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		digest, err := communityDisclosureAuthorityDigest(ctx, tx)
		if err != nil {
			t.Fatal(err)
		}
		return digest
	}
	beforeAdmission := projection()
	invite := access.InviteCreate{ID: strings.Repeat("a", 32), TokenHash: publicKeyID(capability.Public().(ed25519.PublicKey)), PolicyDigest: policy.Digest}
	actor := access.Principal{ProfileID: owner.ProfileID, DeviceID: owner.DeviceID}
	inviteFrame, err := protectedInvitationFrame(fixture.runtime.serverID, actor, invite, 1)
	if err != nil {
		t.Fatal(err)
	}
	invite.Signature = ed25519.Sign(fixture.communityKey.device, inviteFrame)
	community := access.NewStoreWithClock(store.db, store.now)
	if _, err := community.CreateInvite(ctx, store.protectedSession(owner.Token), verifyProtectedInvitation, invite); err != nil {
		t.Fatal(err)
	}
	afterInvite := projection()
	if afterInvite == beforeAdmission {
		t.Fatal("full Community disclosure projection missed an invite change")
	}
	claim := access.InviteRedeem{InviteID: invite.ID, OperationID: strings.Repeat("b", 32), Nickname: "Guest",
		InvitePublicKey:  b64.EncodeToString(capability.Public().(ed25519.PublicKey)),
		ProfilePublicKey: b64.EncodeToString(guestKey.root.Public().(ed25519.PublicKey)),
		DevicePublicKey:  b64.EncodeToString(guestKey.device.Public().(ed25519.PublicKey)),
		AgreementKey:     testRecipientKey(t, 72)}
	claimFrame, err := protectedInviteRedemptionFrame(fixture.runtime.serverID, fixture.runtime.cutoverDigest, claim)
	if err != nil {
		t.Fatal(err)
	}
	claim.InviteSignature = b64.EncodeToString(ed25519.Sign(capability, claimFrame))
	claim.ProfileSignature = b64.EncodeToString(ed25519.Sign(guestKey.root, claimFrame))
	claim.DeviceSignature = b64.EncodeToString(ed25519.Sign(guestKey.device, claimFrame))
	guest, err := community.RedeemInvite(ctx, claim, fixture.runtime.verifyInviteApplicant,
		verifyProtectedInvitationSignature, verifyProtectedPolicyDraft, nil)
	if err != nil {
		t.Fatal(err)
	}
	current, err := access.ReadPolicyHead(ctx, store.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	// An admitted guest can become eligible for disclosure without a new
	// protected policy head. A Host floor over that head alone cannot prove
	// freshness of Community membership after a database restore.
	if current.Draft.Revision != policy.Draft.Revision || current.Digest != policy.Digest {
		t.Fatal("invite admission unexpectedly changed the protected policy head")
	}
	if afterAdmission := projection(); afterAdmission == afterInvite {
		t.Fatal("full Community disclosure projection missed an admission under an unchanged policy head")
	}
	friends := [2]testMemberSigner{newTestMemberSigner(74), newTestMemberSigner(75)}
	communityKeys := [2]ed25519.PrivateKey{fixture.communityKey.device, guestKey.device}
	profiles := [2]string{owner.ProfileID, guest.ProfileID}
	devices := [2]string{owner.DeviceID, guest.DeviceID}
	var request relayCommonCommunityRequest
	request.ServerID, request.CutoverDigest = fixture.runtime.serverID, fixture.runtime.cutoverDigest
	request.RelayID, request.GenerationID = fixture.scope.RelayID, fixture.scope.GenerationID
	request.PolicyRevision, request.PolicyDigest = current.Draft.Revision, current.Digest
	request.Nonce, request.ExpiresAtMS = strings.Repeat("c", 64), fixture.clock.Add(time.Minute).UnixMilli()
	parties := [2]*relayCommunityDisclosureParty{&request.First, &request.Second}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	beforeEphemeral, err := communityDisclosureAuthorityDigest(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `SAVEPOINT common_community_ephemeral`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE protected_policy SET snapshot=CAST(json_set(snapshot,'$.ArchiveHeads."fixture"',7) AS BLOB) WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	afterEphemeral, err := communityDisclosureAuthorityDigest(ctx, tx)
	if err != nil || afterEphemeral != beforeEphemeral {
		t.Fatalf("archive progress changed disclosure authority: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE profiles SET nickname='Updated',revision=revision+1 WHERE profile_id=?`, owner.ProfileID); err != nil {
		t.Fatal(err)
	}
	if afterNickname, err := communityDisclosureAuthorityDigest(ctx, tx); err != nil || afterNickname != beforeEphemeral {
		t.Fatalf("profile presentation changed disclosure authority: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `ROLLBACK TO common_community_ephemeral`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `RELEASE common_community_ephemeral`); err != nil {
		t.Fatal(err)
	}
	for i, party := range parties {
		roster := signTestRelayRoster(t, friends[i].root, friends[i].device, verifiedRelayRoster{}, fixture.clock)
		verified := verifiedTestRelayRoster(t, roster)
		decision, err := observeRelayRoster(ctx, tx, fixture.scope, verified.profileID, fixture.clock, 15*time.Minute, 4, roster,
			func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
				return nil
			})
		if err != nil || decision != relayRosterAccepted {
			t.Fatalf("publish roster %d: %v, %v", i, decision, err)
		}
		*party = relayCommunityDisclosureParty{FriendsProfileID: verified.profileID,
			FriendsDeviceID: roster.Approval.WriterDevice, FriendsRosterHead: verified.head,
			GrantID:            "common-community-" + string(rune('a'+i)),
			CommunityProfileID: profiles[i], CommunityDeviceID: devices[i]}
	}
	if request.First.FriendsProfileID > request.Second.FriendsProfileID {
		request.First, request.Second = request.Second, request.First
		communityKeys[0], communityKeys[1] = communityKeys[1], communityKeys[0]
	}
	beforeGrant, err := communityDisclosureAuthorityDigest(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	for _, party := range [2]relayCommunityDisclosureParty{request.First, request.Second} {
		if err := relaypolicy.IssueCommunityGrant(ctx, tx, fixture.clock,
			testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4, ReservedMembers: 2}), 3,
			party.CommunityProfileID, relaypolicy.GrantRequest{ID: party.GrantID,
				ProfileID: party.FriendsProfileID, Source: relaypolicy.MembershipGrant,
				MembershipIncarnation: party.GrantID, ExpiresAt: fixture.clock.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	afterGrant, err := communityDisclosureAuthorityDigest(ctx, tx)
	if err != nil || afterGrant == beforeGrant {
		t.Fatalf("full Community disclosure projection missed a Relay grant: %v", err)
	}
	frame, err := request.frame()
	if err != nil {
		t.Fatal(err)
	}
	request.First.Signature = b64.EncodeToString(ed25519.Sign(communityKeys[0], frame))
	request.Second.Signature = b64.EncodeToString(ed25519.Sign(communityKeys[1], frame))
	floor := relayCommunityPolicyFloor{ServerID: request.ServerID, CutoverDigest: request.CutoverDigest,
		Revision: current.Draft.Revision, Digest: current.Digest}
	verify := func(value relayCommonCommunityRequest, pinned relayCommunityPolicyFloor) (relayCommonCommunityProof, error) {
		return store.verifyRelayCommonCommunity(ctx, tx, fixture.scope, fixture.clock, pinned, value)
	}
	proof, err := verify(request, floor)
	if err != nil || !proof.matchesRequest(request) || proof.First.Signature != "" || proof.Second.Signature != "" {
		t.Fatalf("two current members: %+v, %v", proof, err)
	}
	// Persist both directional consents. Only their original actions require
	// the other Community device online; opening the card below does not.
	friendDevice := func(deviceID string) ed25519.PrivateKey {
		for _, signer := range friends {
			if publicKeyID(signer.device.Public().(ed25519.PublicKey)) == deviceID {
				return signer.device
			}
		}
		t.Fatal("missing Friends device signer")
		return nil
	}
	var activeActions [2]relaySharedCommunityConsentAction
	for i, party := range [2]relayCommunityDisclosureParty{request.First, request.Second} {
		peer := request.Second
		if i == 1 {
			peer = request.First
		}
		action := relaySharedCommunityConsentAction{Version: 1, ServerID: request.ServerID,
			CutoverDigest: request.CutoverDigest, RelayID: request.RelayID,
			GenerationID: request.GenerationID, OwnerFriendsProfileID: party.FriendsProfileID,
			PeerFriendsProfileID: peer.FriendsProfileID, FriendsDeviceID: party.FriendsDeviceID,
			FriendsRosterHead: party.FriendsRosterHead, CommunityProfileID: party.CommunityProfileID,
			CommunityDeviceID: party.CommunityDeviceID, GrantID: party.GrantID,
			Purpose: relaySharedCommunityPurpose, State: "active", Revision: 1,
			IssuedAtMS: fixture.clock.UnixMilli(), ExpiresAtMS: fixture.clock.Add(time.Minute).UnixMilli()}
		frame, err := action.frame()
		if err != nil {
			t.Fatal(err)
		}
		action.FriendsSignature = b64.EncodeToString(ed25519.Sign(friendDevice(party.FriendsDeviceID), frame))
		action.CommunitySignature = b64.EncodeToString(ed25519.Sign(communityKeys[i], frame))
		activeActions[i] = action
		wrongPeer := action
		wrongPeer.PeerFriendsProfileID = strings.Repeat("f", 64)
		if _, err := store.applyPreparedSharedCommunityConsent(ctx, tx, fixture.scope, fixture.clock, wrongPeer); !errors.Is(err, errRelayCommonCommunityDenied) {
			t.Fatalf("consent signature accepted for another friend: %v", err)
		}
		if revision, err := store.applyPreparedSharedCommunityConsent(ctx, tx, fixture.scope, fixture.clock, action); err != nil || revision != 1 {
			t.Fatalf("store directional consent %d: %d, %v", i, revision, err)
		}
		if revision, err := store.applyPreparedSharedCommunityConsent(ctx, tx, fixture.scope, fixture.clock, action); err != nil || revision != 1 {
			t.Fatalf("exact consent retry %d: %d, %v", i, revision, err)
		}
	}
	hostScope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: request.ServerID,
		CutoverDigest: request.CutoverDigest, RelayID: request.RelayID, GenerationID: request.GenerationID}
	var serial int64
	if err := tx.QueryRowContext(ctx, `SELECT serial FROM community_disclosure_mutation_marker WHERE id=1`).Scan(&serial); err != nil {
		t.Fatal(err)
	}
	hostHead := relayCommunityAuthorityHead{Sequence: 1, OperationID: strings.Repeat("2", 64)}
	hostHead.AuthorityDigest, err = communityDisclosureAuthorityDigest(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO community_disclosure_authority
		(id,project,server_id,cutover_digest,relay_id,generation_id,sequence,operation_id,authority_digest,mutation_serial)
		VALUES(1,?,?,?,?,?,?,?,?,?)`, hostScope.Project, hostScope.ServerID, hostScope.CutoverDigest,
		hostScope.RelayID, hostScope.GenerationID, hostHead.Sequence, hostHead.OperationID,
		hostHead.AuthorityDigest, serial); err != nil {
		t.Fatal(err)
	}
	stored := relayCommonCommunityStoredRequest{Version: 3, Request: request, FirstRevision: 1, SecondRevision: 1}
	stored.Request.First.Signature, stored.Request.Second.Signature = "", ""
	allowedRoute := func(context.Context, *sql.Tx, relayCommonCommunityRequest) error { return nil }
	readStored := func(head relayCommunityAuthorityHead) (relayCommonCommunityStoredProof, error) {
		return store.verifyStoredCommonCommunity(ctx, tx, fixture.scope, hostScope, fixture.clock,
			floor, head, allowedRoute, stored)
	}
	offline, err := readStored(hostHead)
	if err != nil || !offline.matchesRequest(stored) || offline.FirstRevision != 1 || offline.SecondRevision != 1 {
		t.Fatalf("offline peer disclosure: %+v, %v", offline, err)
	}
	wrongHost := hostHead
	wrongHost.Sequence++
	if got, err := readStored(wrongHost); got != (relayCommonCommunityStoredProof{}) ||
		!errors.Is(err, errRelayCommonCommunityDenied) {
		t.Fatalf("stale Host head accepted: %+v, %v", got, err)
	}
	// A consent from another Relay generation must not satisfy the same pair,
	// Community profile, device, roster and grant after a reset.
	otherGeneration := strings.Repeat("f", 64)
	if _, err := tx.ExecContext(ctx, `UPDATE community_disclosure_consents SET generation_id=?
		WHERE owner_friends_profile_id=?`, otherGeneration, request.Second.FriendsProfileID); err != nil {
		t.Fatal(err)
	}
	refreshHost := func(sequence int64) {
		t.Helper()
		if err := tx.QueryRowContext(ctx, `SELECT serial FROM community_disclosure_mutation_marker WHERE id=1`).Scan(&serial); err != nil {
			t.Fatal(err)
		}
		hostHead.Sequence = sequence
		hostHead.OperationID = strings.Repeat(strconv.FormatInt(sequence, 10), 64)
		hostHead.AuthorityDigest, err = communityDisclosureAuthorityDigest(ctx, tx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE community_disclosure_authority
			SET sequence=?,operation_id=?,authority_digest=?,mutation_serial=? WHERE id=1`,
			hostHead.Sequence, hostHead.OperationID, hostHead.AuthorityDigest, serial); err != nil {
			t.Fatal(err)
		}
	}
	refreshHost(2)
	if got, err := readStored(hostHead); got != (relayCommonCommunityStoredProof{}) ||
		!errors.Is(err, errRelayCommonCommunityDenied) {
		t.Fatalf("consent from another Relay generation accepted: %+v, %v", got, err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE community_disclosure_consents SET generation_id=?
		WHERE owner_friends_profile_id=?`, request.GenerationID, request.Second.FriendsProfileID); err != nil {
		t.Fatal(err)
	}
	refreshHost(3)
	if got, err := readStored(hostHead); err != nil || !got.matchesRequest(stored) {
		t.Fatalf("same-generation consent did not recover: %+v, %v", got, err)
	}
	revoke := relaySharedCommunityConsentAction{Version: 1, ServerID: request.ServerID,
		CutoverDigest: request.CutoverDigest, RelayID: request.RelayID,
		GenerationID: request.GenerationID, OwnerFriendsProfileID: request.Second.FriendsProfileID,
		PeerFriendsProfileID: request.First.FriendsProfileID, FriendsDeviceID: request.Second.FriendsDeviceID,
		FriendsRosterHead:  request.Second.FriendsRosterHead,
		CommunityProfileID: request.Second.CommunityProfileID, Purpose: relaySharedCommunityPurpose,
		State: "revoked", Revision: 2, IssuedAtMS: fixture.clock.UnixMilli(),
		ExpiresAtMS: fixture.clock.Add(time.Minute).UnixMilli()}
	frame, err = revoke.frame()
	if err != nil {
		t.Fatal(err)
	}
	revoke.FriendsSignature = b64.EncodeToString(ed25519.Sign(friendDevice(request.Second.FriendsDeviceID), frame))
	if revision, err := store.applyPreparedSharedCommunityConsent(ctx, tx, fixture.scope, fixture.clock, revoke); err != nil || revision != 2 {
		t.Fatalf("Friends-only revoke without Community credentials: %d, %v", revision, err)
	}
	if _, err := store.applyPreparedSharedCommunityConsent(ctx, tx, fixture.scope, fixture.clock, activeActions[1]); !errors.Is(err, errRelayCommonCommunityDenied) {
		t.Fatalf("old active consent replay over revoke: %v", err)
	}
	if got, err := readStored(hostHead); got != (relayCommonCommunityStoredProof{}) ||
		!errors.Is(err, errRelayCommonCommunityDenied) {
		t.Fatalf("unfinalized Host transition accepted: %+v, %v", got, err)
	}
	if err := tx.QueryRowContext(ctx, `SELECT serial FROM community_disclosure_mutation_marker WHERE id=1`).Scan(&serial); err != nil {
		t.Fatal(err)
	}
	hostHead.Sequence, hostHead.OperationID = 4, strings.Repeat("4", 64)
	hostHead.AuthorityDigest, err = communityDisclosureAuthorityDigest(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE community_disclosure_authority
		SET sequence=?,operation_id=?,authority_digest=?,mutation_serial=? WHERE id=1`, hostHead.Sequence,
		hostHead.OperationID, hostHead.AuthorityDigest, serial); err != nil {
		t.Fatal(err)
	}
	if got, err := readStored(hostHead); got != (relayCommonCommunityStoredProof{}) ||
		!errors.Is(err, errRelayCommonCommunityDenied) {
		t.Fatalf("revoked consent accepted after Host finalize: %+v, %v", got, err)
	}
	deny := func(label string, value relayCommonCommunityRequest, pinned relayCommunityPolicyFloor) {
		t.Helper()
		if got, err := verify(value, pinned); got != (relayCommonCommunityProof{}) || !errors.Is(err, errRelayCommonCommunityDenied) {
			t.Fatalf("%s disclosed: %+v, %v", label, got, err)
		}
	}
	stale := floor
	stale.Revision++
	deny("policy rollback", request, stale)
	changed := request
	changed.Nonce = strings.Repeat("f", 64)
	deny("different nonce", changed, floor)
	for _, signer := range friends {
		if publicKeyID(signer.root.Public().(ed25519.PublicKey)) != request.Second.FriendsProfileID {
			continue
		}
		prior, err := loadRelayRoster(ctx, tx, fixture.scope, request.Second.FriendsProfileID)
		if err != nil {
			t.Fatal(err)
		}
		updated := signTestRelayRoster(t, signer.root, signer.device,
			verifiedTestRelayRoster(t, prior.proof), fixture.clock)
		decision, err := observeRelayRoster(ctx, tx, fixture.scope, request.Second.FriendsProfileID,
			fixture.clock, 15*time.Minute, 4, updated,
			func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
				return nil
			})
		if err != nil || decision != relayRosterAccepted {
			t.Fatalf("roster change: %v, %v", decision, err)
		}
		deny("changed roster", request, floor)
		request.Second.FriendsRosterHead = verifiedTestRelayRoster(t, updated).head
		frame, err = request.frame()
		if err != nil {
			t.Fatal(err)
		}
		request.First.Signature = b64.EncodeToString(ed25519.Sign(communityKeys[0], frame))
		request.Second.Signature = b64.EncodeToString(ed25519.Sign(communityKeys[1], frame))
		if recovered, err := verify(request, floor); err != nil || !recovered.matchesRequest(request) {
			t.Fatalf("fresh consent after roster change: %+v, %v", recovered, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE relay_session_rosters SET quarantined=1 WHERE profile_id=?`, request.Second.FriendsProfileID); err != nil {
		t.Fatal(err)
	}
	deny("roster quarantine", request, floor)
	if _, err := tx.ExecContext(ctx, `UPDATE relay_session_rosters SET quarantined=0 WHERE profile_id=?`, request.Second.FriendsProfileID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `SAVEPOINT common_community_ban`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := relaypolicy.SetProfileBan(ctx, tx, fixture.clock, request.Second.FriendsProfileID, 0, true); err != nil {
		t.Fatal(err)
	}
	deny("Relay profile ban", request, floor)
	if _, err := tx.ExecContext(ctx, `ROLLBACK TO common_community_ban`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `RELEASE common_community_ban`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE relay_admission_grants SET revoked_at_ms=? WHERE grant_id=?`, fixture.clock.UnixMilli(), request.Second.GrantID); err != nil {
		t.Fatal(err)
	}
	deny("grant revocation", request, floor)
}
