package main

import (
	"context"
	"crypto/ed25519"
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

func decodeRelayCommonCommunityStoredRequest(raw json.RawMessage) (relayCommonCommunityStoredRequest, error) {
	var denied relayCommonCommunityStoredRequest
	object, err := decodeRelayDenyPolicyObject(raw, "version", "request", "firstRevision", "secondRevision")
	if err != nil {
		return denied, errRelayCommonCommunityDenied
	}
	request, err := decodeRelayCommonCommunityRequest(object["request"])
	if err != nil || json.Unmarshal(raw, &denied) != nil || denied.Version != 3 ||
		request != denied.Request || denied.Request.First.Signature != "" || denied.Request.Second.Signature != "" {
		return relayCommonCommunityStoredRequest{}, errRelayCommonCommunityDenied
	}
	return denied, nil
}

func decodeRelaySharedCommunityConsentAction(raw json.RawMessage) (relaySharedCommunityConsentAction, error) {
	var denied relaySharedCommunityConsentAction
	_, err := decodeRelayDenyPolicyObject(raw, "version", "serverId", "cutoverDigest", "relayId",
		"generationId", "ownerFriendsProfileId", "peerFriendsProfileId", "friendsDeviceId",
		"friendsRosterHead", "communityProfileId", "communityDeviceId", "grantId", "purpose",
		"state", "revision", "issuedAtMs", "expiresAtMs", "friendsSignature", "communitySignature")
	if err != nil || json.Unmarshal(raw, &denied) != nil || denied.Version != 1 ||
		denied.Purpose != relaySharedCommunityPurpose ||
		(denied.State != "active" && denied.State != "revoked") {
		return relaySharedCommunityConsentAction{}, errRelayCommonCommunityDenied
	}
	return denied, nil
}

func (mailbox relayDeviceMailbox) proveCommonCommunityHTTP(ctx context.Context,
	controller *http.ResponseController, request relayCommonCommunityRequest, binding [32]byte,
	credential string, reply func(any) error) error {
	if mailbox.gate == nil || mailbox.commonCommunityWitness == nil || mailbox.commonCommunityHostObserve == nil ||
		len(mailbox.commonCommunityHostKey) != ed25519.PublicKeySize || mailbox.authorize == nil ||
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
	observe := func(held context.Context, tx *sql.Tx, proof relayCommonCommunityProof) (relayCommunityClientAttestation, error) {
		var denied relayCommunityClientAttestation
		scope := relayCommunityAuthorityScope{Project: mailbox.gate.project,
			ServerID: proof.ServerID, CutoverDigest: proof.CutoverDigest,
			RelayID:      mailbox.gate.authority.scope.RelayID,
			GenerationID: mailbox.gate.authority.scope.GenerationID}
		var artifact relayCommunityClientAttestation
		head, err := observeCommunityDisclosureHeld(held, tx, scope, proof.RequestDigest, proof.Nonce,
			func(ctx context.Context, current relayCommunityAuthorityHead, digest, nonce string) error {
				var exchangeErr error
				artifact, exchangeErr = mailbox.commonCommunityHostObserve(ctx, current, digest, nonce, proof.ExpiresAtMS)
				return exchangeErr
			})
		if err != nil || !artifact.binds(scope, head, proof, mailbox.gate.clock()) ||
			!artifact.verifySignature(mailbox.commonCommunityHostKey) {
			return denied, errRelayCommonCommunityDenied
		}
		return artifact, nil
	}
	_, err := mailbox.gate.commonCommunityProofWithAuthentication(ctx, mailbox.commonCommunityWitness,
		verifyRoute, request, authenticate, observe,
		func(held context.Context, proof relayCommonCommunityProof, artifact relayCommunityClientAttestation) error {
			if !proof.matchesRequest(request) || !time.UnixMilli(proof.ExpiresAtMS).After(mailbox.gate.clock()) ||
				!time.UnixMilli(artifact.ExpiresAtMS).After(mailbox.gate.clock()) {
				return errRelayCommonCommunityDenied
			}
			return relayMailboxHandoff(held, controller, func() error {
				return reply(struct {
					Proof           relayCommonCommunityProof       `json:"proof"`
					HostAttestation relayCommunityClientAttestation `json:"hostAttestation"`
				}{Proof: proof, HostAttestation: artifact})
			})
		})
	return err
}
