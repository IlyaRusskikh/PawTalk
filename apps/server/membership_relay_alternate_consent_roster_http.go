package main

import (
	"context"
	"database/sql"
	"net/http"
	"slices"
	"time"
)

// Discovery shares the same completed origin as an alternate invitation. It
// returns signed evidence of candidates without selecting or admitting one.
func (mailbox relayDeviceMailbox) alternateConsentRosterHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error,
) error {
	if request.op != "getAlternateConsentRoster" || !mailbox.siblingConsentHTTPEnabled() ||
		!validHexID(request.digest, 64) || !validHexID(request.knownHead, 64) ||
		request.knownRevision < 1 || request.knownRevision > relayHostSafeInteger {
		return errRelayDirectRouteDenied
	}
	return mailbox.directConsentRefreshReadHTTP(ctx, controller, binding, credential, reply,
		func(ctx context.Context, tx *sql.Tx, publisher relayDirectConsentPublisher, now time.Time, actor relayDirectRoutePairParticipant) (any, time.Time, error) {
			state, err := mailbox.readAlternateConsentAnchor(ctx, tx, now, request.digest, actor)
			if err != nil {
				return nil, time.Time{}, err
			}
			if !slices.ContainsFunc(state.roster.proof.Record.Devices, func(device relayRosterDevice) bool {
				return device.DeviceID != state.peer.Device.DeviceID
			}) {
				return nil, time.Time{}, errRelayDirectRouteDenied
			}
			chain, err := friendTargetRosterChain(ctx, tx, publisher.gate.authority.scope, state.roster, request.knownRevision, request.knownHead)
			if err != nil {
				return nil, time.Time{}, errRelayDirectRouteDenied
			}
			return relayDirectConsentRefreshRosterReply{Roster: state.roster.proof, Chain: chain}, state.deadline, nil
		})
}
