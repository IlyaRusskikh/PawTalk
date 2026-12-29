//go:build linux || windows

package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/access"
)

func TestCommonCommunityDisclosureRequiresIndependentFreshnessAndTwoExactConsents(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx := t.Context()
	tx, err := fixture.runtime.store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	head, err := access.ReadPolicyHead(ctx, tx, nil)
	if err != nil {
		t.Fatal(err)
	}
	firstProfile, secondProfile := strings.Repeat("1", 64), strings.Repeat("2", 64)
	request := relayCommonCommunityRequest{
		ServerID: fixture.runtime.serverID, CutoverDigest: fixture.runtime.cutoverDigest,
		RelayID: fixture.scope.RelayID, GenerationID: fixture.scope.GenerationID,
		FriendshipEpisode: strings.Repeat("d", 64),
		PolicyRevision:    head.Draft.Revision, PolicyDigest: head.Digest, Nonce: strings.Repeat("a", 64),
		ExpiresAtMS: fixture.clock.Add(time.Minute).UnixMilli(),
		First: relayCommunityDisclosureParty{FriendsProfileID: firstProfile, FriendsDeviceID: strings.Repeat("3", 64),
			FriendsRosterHead: strings.Repeat("8", 64),
			GrantID:           "first", CommunityProfileID: fixture.member.ProfileID, CommunityDeviceID: fixture.member.DeviceID},
		Second: relayCommunityDisclosureParty{FriendsProfileID: secondProfile, FriendsDeviceID: strings.Repeat("4", 64),
			FriendsRosterHead: strings.Repeat("9", 64),
			GrantID:           "second", CommunityProfileID: strings.Repeat("5", 64), CommunityDeviceID: strings.Repeat("6", 64)},
	}
	frame, err := request.frame()
	if err != nil {
		t.Fatal(err)
	}
	request.First.Signature = b64.EncodeToString(ed25519.Sign(fixture.communityKey.device, frame))
	request.Second.Signature = request.First.Signature
	digest, err := request.digest()
	if err != nil {
		t.Fatal(err)
	}
	first, second := request.First, request.Second
	first.Signature, second.Signature = "", ""
	bound := relayCommonCommunityProof{ServerID: request.ServerID, CutoverDigest: request.CutoverDigest,
		PolicyRevision: request.PolicyRevision, PolicyDigest: request.PolicyDigest,
		RequestDigest: digest, Nonce: request.Nonce, FriendshipEpisode: request.FriendshipEpisode,
		First: first, Second: second, ExpiresAtMS: request.ExpiresAtMS}
	if !bound.matchesRequest(request) {
		t.Fatal("exact request did not match its proof")
	}
	for _, mutation := range []func(*relayCommonCommunityRequest){
		func(value *relayCommonCommunityRequest) { value.Nonce = strings.Repeat("d", 64) },
		func(value *relayCommonCommunityRequest) { value.FriendshipEpisode = strings.Repeat("e", 64) },
		func(value *relayCommonCommunityRequest) { value.Second.FriendsProfileID = strings.Repeat("e", 64) },
		func(value *relayCommonCommunityRequest) { value.Second.GrantID = "other" },
		func(value *relayCommonCommunityRequest) { value.Second.Signature = strings.Repeat("a", 86) },
		func(value *relayCommonCommunityRequest) { value.PolicyDigest = strings.Repeat("f", 64) },
	} {
		changed := request
		mutation(&changed)
		if bound.matchesRequest(changed) {
			t.Fatal("proof matched another pair, nonce, grant or policy")
		}
	}
	if !ed25519.Verify(fixture.communityKey.device.Public().(ed25519.PublicKey), frame,
		mustDecodeRelayCommonCommunitySignature(t, request.First.Signature)) {
		t.Fatal("fixture signature was not valid for exact consent")
	}
	changedFrame := request
	changedFrame.Second.FriendsRosterHead = strings.Repeat("b", 64)
	otherFrame, err := changedFrame.frame()
	if err != nil || ed25519.Verify(fixture.communityKey.device.Public().(ed25519.PublicKey), otherFrame,
		mustDecodeRelayCommonCommunitySignature(t, request.First.Signature)) {
		t.Fatal("consent signature did not bind the pair and roster head")
	}
	floor := relayCommunityPolicyFloor{ServerID: request.ServerID, CutoverDigest: request.CutoverDigest,
		Revision: head.Draft.Revision, Digest: head.Digest}
	deny := func(name string, pinned relayCommunityPolicyFloor, value relayCommonCommunityRequest) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			proof, err := fixture.runtime.store.verifyRelayCommonCommunity(ctx, tx, fixture.scope, fixture.clock, pinned, value)
			if proof != (relayCommonCommunityProof{}) || !errors.Is(err, errRelayCommonCommunityDenied) {
				t.Fatalf("disclosed without a complete proof: %+v, %v", proof, err)
			}
		})
	}
	deny("no independent floor", relayCommunityPolicyFloor{}, request)
	stale := floor
	stale.Digest = strings.Repeat("f", 64)
	deny("restored policy disagrees with external floor", stale, request)
	stale = floor
	stale.Revision++
	deny("restored policy precedes external floor", stale, request)
	stale = floor
	stale.Revision = 0
	deny("unwitnessed policy head", stale, request)
	changed := request
	changed.Second.CommunityProfileID = request.First.CommunityProfileID
	deny("same Community profile twice", floor, changed)
	changed = request
	changed.ExpiresAtMS = fixture.clock.UnixMilli()
	deny("expired consent", floor, changed)
	changed = request
	changed.First.Signature = ""
	deny("missing first signature", floor, changed)
	changed = request
	changed.Second.Signature = ""
	deny("missing second signature", floor, changed)
	changed = request
	changed.GenerationID = strings.Repeat("7", 64)
	deny("other Relay generation", floor, changed)
	if proof, err := fixture.gate.commonCommunityProof(ctx, nil, nil, request); proof != (relayCommonCommunityProof{}) ||
		!errors.Is(err, errRelayCommonCommunityDenied) {
		t.Fatalf("missing Host-independent witness: %+v, %v", proof, err)
	}
	called := false
	if proof, err := fixture.gate.commonCommunityProof(ctx, func(context.Context) (relayCommunityPolicyFloor, error) {
		called = true
		return floor, nil
	}, nil, request); proof != (relayCommonCommunityProof{}) ||
		!errors.Is(err, errRelayCommonCommunityDenied) || called {
		t.Fatalf("missing signed friendship provenance: %+v, %v; witness called: %v", proof, err, called)
	}
	// Neither the owner's valid Community signature nor an active Relay gate
	// makes the invented second membership a common Community.
	deny("grant alone cannot identify a second member", floor, request)
}

func mustDecodeRelayCommonCommunitySignature(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := decodeFixed(value, ed25519.SignatureSize)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}
