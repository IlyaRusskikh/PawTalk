package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"net/http"
	"time"

	"pawtalk/server/internal/access"
	"pawtalk/server/internal/relaypolicy"
)

// These operations remain unavailable unless the independent Host issuer has
// been installed by the managed launcher. The current policy floor is derived
// only inside the transaction verified against that Host's exact head.
func (mailbox relayDeviceMailbox) commonCommunityV3Ready() bool {
	return mailbox.gate != nil && mailbox.gate.runtime != nil && mailbox.authorize != nil &&
		mailbox.commonCommunityHostObserve != nil &&
		len(mailbox.commonCommunityHostKey) == ed25519.PublicKeySize
}

func (mailbox relayDeviceMailbox) commonCommunityRoute(ctx context.Context, tx *sql.Tx,
	request relayCommonCommunityRequest) error {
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

func (mailbox relayDeviceMailbox) recordSharedCommunityConsentHTTP(ctx context.Context,
	controller *http.ResponseController, action relaySharedCommunityConsentAction, binding [32]byte,
	credential string, reply func(any) error) error {
	if !mailbox.commonCommunityV3Ready() || binding == [32]byte{} || controller == nil || reply == nil {
		return errRelayCommonCommunityDenied
	}
	scope := relayCommunityAuthorityScope{Project: mailbox.gate.project, ServerID: action.ServerID,
		CutoverDigest: action.CutoverDigest, RelayID: action.RelayID, GenerationID: action.GenerationID}
	revision, err := mailbox.gate.recordSharedCommunityConsent(ctx, scope, action,
		func(ctx context.Context, tx *sql.Tx, action relaySharedCommunityConsentAction) error {
			session, err := mailbox.gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayDirectReceive)
			if err != nil || session.Claim.ProfileID != action.OwnerFriendsProfileID ||
				session.Claim.DeviceID != action.FriendsDeviceID ||
				session.Claim.RosterHead != action.FriendsRosterHead ||
				(action.State == "active" && session.GrantID != action.GrantID) {
				return errRelayCommonCommunityDenied
			}
			return nil
		})
	if err != nil {
		return errRelayCommonCommunityDenied
	}
	return relayMailboxHandoff(ctx, controller, func() error {
		return reply(struct {
			Revision int64 `json:"revision"`
		}{Revision: revision})
	})
}

func (mailbox relayDeviceMailbox) proveCommonCommunityStoredHTTP(ctx context.Context,
	controller *http.ResponseController, request relayCommonCommunityStoredRequest, binding [32]byte,
	credential string, reply func(any) error) error {
	if !mailbox.commonCommunityV3Ready() || binding == [32]byte{} || controller == nil || reply == nil {
		return errRelayCommonCommunityDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return errRelayCommonCommunityDenied
	}
	defer release()
	tx, err := gate.authority.db.BeginTx(held, nil)
	if err != nil {
		return errRelayCommonCommunityDenied
	}
	defer tx.Rollback()
	if access.VerifyDisclosureGuarded(held, gate.authority.db, tx) != nil ||
		gate.authority.verifyHost(held, tx, gate.runtime, gate.project, observation) != nil {
		return errRelayCommonCommunityDenied
	}
	base := request.Request
	session, err := gate.runtime.resolveAuthorized(held, tx, credential, binding, relayDirectReceive)
	if err != nil {
		return errRelayCommonCommunityDenied
	}
	match := func(party relayCommunityDisclosureParty) bool {
		return session.Claim.ProfileID == party.FriendsProfileID &&
			session.Claim.DeviceID == party.FriendsDeviceID &&
			session.Claim.RosterHead == party.FriendsRosterHead && session.GrantID == party.GrantID
	}
	if !match(base.First) && !match(base.Second) || mailbox.commonCommunityRoute(held, tx, base) != nil {
		return errRelayCommonCommunityDenied
	}
	digest, err := request.digest()
	if err != nil {
		return errRelayCommonCommunityDenied
	}
	scope := relayCommunityAuthorityScope{Project: gate.project, ServerID: base.ServerID,
		CutoverDigest: base.CutoverDigest, RelayID: base.RelayID, GenerationID: base.GenerationID}
	var artifact relayCommunityClientAttestation
	head, err := observeCommunityDisclosureHeld(held, tx, scope, digest, base.Nonce,
		func(ctx context.Context, current relayCommunityAuthorityHead, digest, nonce string) error {
			var exchangeErr error
			artifact, exchangeErr = mailbox.commonCommunityHostObserve(ctx, current, digest, nonce, base.ExpiresAtMS)
			return exchangeErr
		})
	if err != nil || gate.authority.verifyHost(held, tx, gate.runtime, gate.project, observation) != nil {
		return errRelayCommonCommunityDenied
	}
	// The independent Host signed the exact authority projection while this
	// writer transaction was held. That projection includes the policy's
	// authority fields and every signed policy proof. Its mutation marker and
	// Host PREPARE/FINALIZE guard close disclosure after any uncovered writer.
	// Thus this floor is read from the same Host-verified snapshot, never from
	// restored SQLite on its own. The request digest signed above binds the
	// revision and digest to the Host attestation.
	policy, err := access.ReadPolicyHead(held, tx, nil)
	if err != nil {
		return errRelayCommonCommunityDenied
	}
	floor := relayCommunityPolicyFloor{ServerID: base.ServerID, CutoverDigest: base.CutoverDigest,
		Revision: policy.Draft.Revision, Digest: policy.Digest}
	proof, err := gate.runtime.store.verifyStoredCommonCommunity(held, tx, gate.authority.scope,
		scope, gate.clock(), floor, head, mailbox.commonCommunityRoute, request)
	if err != nil || !proof.matchesRequest(request) || !artifact.bindsStored(scope, proof, gate.clock()) ||
		!artifact.verifySignature(mailbox.commonCommunityHostKey) ||
		gate.authority.verifyHost(held, tx, gate.runtime, gate.project, observation) != nil ||
		!time.UnixMilli(proof.ExpiresAtMS).After(gate.clock()) {
		return errRelayCommonCommunityDenied
	}
	return relayMailboxHandoff(held, controller, func() error {
		return reply(struct {
			Proof           relayCommonCommunityStoredProof `json:"proof"`
			HostAttestation relayCommunityClientAttestation `json:"hostAttestation"`
		}{Proof: proof, HostAttestation: artifact})
	})
}
