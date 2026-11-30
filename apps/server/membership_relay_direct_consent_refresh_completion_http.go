package main

import (
	"context"
	"database/sql"
	"net/http"
	"time"
)

type relayDirectConsentRefreshCompletionReply struct {
	SendRevision     int64  `json:"sendRevision"`
	ReceiveRevision  int64  `json:"receiveRevision"`
	RouteExpiresAtMS int64  `json:"routeExpiresAtMs"`
	LocalRosterHead  string `json:"localRosterHead"`
	PeerRosterHead   string `json:"peerRosterHead"`
}

func (mailbox relayDeviceMailbox) directConsentRefreshCompletionHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error,
) error {
	if request.op != "getDirectConsentRefreshCompletion" || !mailbox.directConsentIssueHTTPEnabled() ||
		!validHexID(request.digest, 64) || !validHexID(request.anchorDigest, 64) || request.digest == request.anchorDigest {
		return errRelayDirectRouteDenied
	}
	return mailbox.directConsentRefreshReadHTTP(ctx, controller, binding, credential, reply,
		func(ctx context.Context, tx *sql.Tx, publisher relayDirectConsentPublisher, now time.Time, actor relayDirectRoutePairParticipant) (any, time.Time, error) {
			return publisher.readDirectConsentRefreshCompletion(ctx, tx, now, actor, request.anchorDigest, request.digest)
		})
}

// A completed but suspended successor can be an anchor for another refresh.
// The returned revisions record the historical commit. They do not claim
// that its delivery permission still matches the current signed heads.
func (publisher relayDirectConsentPublisher) readDirectConsentRefreshCompletion(ctx context.Context, tx *sql.Tx, now time.Time,
	actor relayDirectRoutePairParticipant, anchorDigest, digest string,
) (relayDirectConsentRefreshCompletionReply, time.Time, error) {
	denied := relayDirectConsentRefreshCompletionReply{}
	scope := publisher.gate.authority.scope
	record, err := loadRelayDirectConsentRefresh(ctx, tx, scope, anchorDigest)
	if err != nil || record.confirmations != 3 || record.digest != digest {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	successor, err := publisher.loadSamePairRefreshOffer(ctx, tx, record)
	if err != nil {
		return denied, time.Time{}, err
	}
	state, err := publisher.readSamePairConsentRefreshState(ctx, tx, now, actor, digest)
	if err != nil {
		return denied, time.Time{}, err
	}
	history := successor.Terms.route
	if history.First.RosterHead == state.route.First.RosterHead && history.Second.RosterHead == state.route.Second.RosterHead {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	if _, err := publisher.readConsentRefreshAncestor(ctx, tx, successor, anchorDigest); err != nil {
		return denied, time.Time{}, err
	}
	first, second, direction := history.First, history.Second, 0
	if state.route.Second == actor {
		first, second, direction = second, first, 1
	}
	return relayDirectConsentRefreshCompletionReply{
		SendRevision: state.route.ExpectedRevisions[direction], ReceiveRevision: state.route.ExpectedRevisions[1-direction],
		RouteExpiresAtMS: history.ExpiresAtMS, LocalRosterHead: first.RosterHead, PeerRosterHead: second.RosterHead,
	}, state.deadline, nil
}
