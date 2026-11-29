package main

import (
	"context"
	"database/sql"
)

const relayDirectConsentSessionScopes = relayDirectSend | relayDirectReceive

// Bind the control operation to the authenticated device on this TLS
// connection. The selected experimental policy requires both existing direct
// scopes for consent. It does not grant scopes or authorize any peer by itself.
func (publisher relayDirectConsentPublisher) deviceSessionActor(binding [32]byte, credential string) relayDirectConsentActor {
	return func(ctx context.Context, tx *sql.Tx) (relayDirectRoutePairParticipant, error) {
		actor, _, err := publisher.resolveDeviceConsentSession(ctx, tx, binding, credential)
		return actor, err
	}
}

func (publisher relayDirectConsentPublisher) resolveDeviceConsentSession(ctx context.Context, tx *sql.Tx,
	binding [32]byte, credential string) (relayDirectRoutePairParticipant, int64, error) {
	if publisher.gate == nil || publisher.gate.runtime == nil {
		return relayDirectRoutePairParticipant{}, 0, errRelayDirectRouteDenied
	}
	session, err := publisher.gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayDirectConsentSessionScopes)
	if err != nil || session.GrantID == "" {
		return relayDirectRoutePairParticipant{}, 0, errRelayDirectRouteDenied
	}
	return relayDirectRoutePairParticipant{
		Device:  relayDirectRoutePairDevice{ProfileID: session.Claim.ProfileID, DeviceID: session.Claim.DeviceID},
		GrantID: session.GrantID, RosterHead: session.Claim.RosterHead,
	}, session.ExpiresMS, nil
}

func (publisher relayDirectConsentPublisher) confirmDeviceSession(ctx context.Context, terms relayDirectConsentTerms,
	actor relayDirectRoutePairDevice, binding [32]byte, credential string) (bool, error) {
	return publisher.confirm(ctx, terms, actor, publisher.deviceSessionActor(binding, credential))
}

func (publisher relayDirectConsentPublisher) invalidateDeviceSession(ctx context.Context, pair relayDirectConsentPair,
	expectedFence int64, operation string, binding [32]byte, credential string) error {
	return publisher.invalidate(ctx, pair, expectedFence, operation, publisher.deviceSessionActor(binding, credential))
}
