package main

import (
	"context"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// Announce this capability only after an authenticated finish on a persistent
// mailbox. The same qualified Host v4 policy must admit the issuer, event and
// reverse-receipt routes; supplying limits alone must not advertise it.
func (handler *relayMailboxHTTPHandler) preacceptEventsHTTPEnabled() bool {
	if handler == nil || handler.storageClass != "persistent" {
		return false
	}
	mailbox := handler.mailbox
	return mailbox.qualifiedOpaqueFriendCapacity() && mailbox.broker != nil &&
		mailbox.friendRequests != nil && mailbox.friendRequests.maxTTL > 0 && mailbox.signalPreKeys != nil
}

// This narrow issuer only records a capability for a previously published,
// exact-device friend request. The issuer validates the current Host authority,
// grants and rosters in its writer transition. Stock mailbox construction leaves
// opaqueFriendLimits nil until the v4 Host and receipt paths are qualified.
func (mailbox relayDeviceMailbox) issueOpaqueFriendCapabilityHTTP(ctx context.Context,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error) error {
	if request.op != "issueOpaqueFriendCapability" || !mailbox.qualifiedOpaqueFriendCapacity() ||
		mailbox.gate == nil || !relayPreacceptAuthorityProtocol(mailbox.gate.authority.protocol) ||
		request.expiresAtMS <= 0 || request.expiresAtMS > relayHostSafeInteger || reply == nil {
		return relaypolicy.ErrOpaqueFriendDenied
	}
	expiry, err := mailbox.issueOpaqueFriendCapability(ctx, binding, credential,
		request.recipientID, request.recipientDeviceID, request.requestID,
		request.opaqueBearer, time.UnixMilli(request.expiresAtMS))
	if err != nil {
		return err
	}
	return reply(struct {
		ExpiresAtMS int64 `json:"expiresAtMs"`
	}{ExpiresAtMS: expiry.UnixMilli()})
}
