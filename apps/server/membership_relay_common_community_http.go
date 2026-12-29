package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// The outer mailbox parser and this nested decoder reject unknown and
// repeated fields. Friendship evidence and episode identifiers never enter
// this request or the Relay response.
func decodeRelayCommonCommunityRequest(raw json.RawMessage) (relayCommonCommunityRequest, error) {
	var denied relayCommonCommunityRequest
	fields := []string{"serverId", "cutoverDigest", "relayId", "generationId",
		"policyRevision", "policyDigest", "nonce", "expiresAtMs", "first", "second"}
	object, err := decodeRelayDenyPolicyObject(raw, fields...)
	if err != nil {
		return denied, errRelayCommonCommunityDenied
	}
	partyFields := []string{"friendsProfileId", "friendsDeviceId", "friendsRosterHead", "grantId",
		"communityProfileId", "communityDeviceId", "signature"}
	for _, key := range []string{"first", "second"} {
		if _, err := decodeRelayDenyPolicyObject(object[key], partyFields...); err != nil {
			return denied, errRelayCommonCommunityDenied
		}
	}
	if json.Unmarshal(raw, &denied) != nil {
		return relayCommonCommunityRequest{}, errRelayCommonCommunityDenied
	}
	return denied, nil
}

func (mailbox relayDeviceMailbox) proveCommonCommunityHTTP(ctx context.Context,
	controller *http.ResponseController, request relayCommonCommunityRequest, binding [32]byte,
	credential string, reply func(any) error) error {
	if mailbox.gate == nil || mailbox.commonCommunityWitness == nil || mailbox.authorize == nil ||
		binding == [32]byte{} || controller == nil || reply == nil {
		return errRelayCommonCommunityDenied
	}
	authenticate := func(ctx context.Context, tx *sql.Tx) error {
		session, err := mailbox.gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayDirectReceive)
		if err != nil {
			return errRelayCommonCommunityDenied
		}
		match := func(party relayCommunityDisclosureParty) bool {
			return session.Claim.ProfileID == party.FriendsProfileID &&
				session.Claim.DeviceID == party.FriendsDeviceID &&
				session.Claim.RosterHead == party.FriendsRosterHead && session.GrantID == party.GrantID
		}
		if !match(request.First) && !match(request.Second) {
			return errRelayCommonCommunityDenied
		}
		return nil
	}
	verifyRoute := func(ctx context.Context, tx *sql.Tx, request relayCommonCommunityRequest) error {
		now := mailbox.gate.clock()
		for _, pair := range [2][2]relayCommunityDisclosureParty{{request.First, request.Second},
			{request.Second, request.First}} {
			address := relaypolicy.DeviceEnvelopeAddress{SenderID: pair[0].FriendsProfileID,
				SenderDeviceID: pair[0].FriendsDeviceID, RecipientID: pair[1].FriendsProfileID,
				RecipientDeviceID: pair[1].FriendsDeviceID}
			route, err := mailbox.authorize(ctx, tx, mailbox.gate.authority.scope, address, now)
			if err != nil || route.SenderGrantID != pair[0].GrantID || route.RecipientGrantID != pair[1].GrantID ||
				!route.ExpiresAt.After(now) || route.Revision <= 0 {
				return errRelayCommonCommunityDenied
			}
		}
		return nil
	}
	_, err := mailbox.gate.commonCommunityProofWithAuthentication(ctx, mailbox.commonCommunityWitness,
		verifyRoute, request, authenticate, func(held context.Context, proof relayCommonCommunityProof) error {
			if !proof.matchesRequest(request) || !time.UnixMilli(proof.ExpiresAtMS).After(mailbox.gate.clock()) {
				return errRelayCommonCommunityDenied
			}
			return relayMailboxHandoff(held, controller, func() error {
				return reply(struct {
					Proof relayCommonCommunityProof `json:"proof"`
				}{Proof: proof})
			})
		})
	return err
}
