package main

import (
	"context"
	"encoding/hex"
	"net/http"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayOwnDeviceCredentialReply struct {
	Credential string `json:"credential"`
}

const relayOwnDeviceSyncPacketLimit = 2048

func (handler *relayMailboxHTTPHandler) handleOwnDeviceSyncHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error) error {
	mailbox := handler.mailbox
	if mailbox.gate == nil || mailbox.gate.runtime == nil || !mailbox.gate.runtime.ownDeviceSync ||
		request.routeRevision <= 0 || request.routeRevision > relayHostSafeInteger {
		return errRelaySessionDenied
	}
	mailbox.ownDeviceRevision = request.routeRevision
	mailbox.ownDeviceContent = request.op == "submitOwnDeviceContent" || request.op == "pendingOwnDeviceContent" ||
		request.op == "fetchOwnDeviceContent" || request.op == "acknowledgeOwnDeviceContent"
	if mailbox.ownDeviceContent && !mailbox.gate.runtime.ownDeviceContent {
		return errRelaySessionDenied
	}
	mailbox.ownDeviceSender = request.senderDeviceID
	if request.op == "pendingOwnDeviceSync" || request.op == "pendingOwnDeviceContent" {
		if !validHexID(request.senderDeviceID, 64) {
			return errRelaySessionDenied
		}
		scope := relayInboxScope(binding, credential)
		scope.senderDevice, scope.routeRevision = request.senderDeviceID, request.routeRevision
		after, err := handler.ownDeviceCursors.resolve(request.cursor, scope)
		if err != nil {
			return err
		}
		return mailbox.discover(ctx, binding, credential, after,
			replyMailboxPage[relaypolicy.DeviceEnvelopeKey, relayPendingEnvelope](&handler.ownDeviceCursors, scope, controller, reply))
	}
	if !validHexID(request.envelopeID, 64) {
		return errRelaySessionDenied
	}
	storedID := relayOwnDeviceEnvelopePrefix + request.envelopeID
	if request.op == "submitOwnDeviceSync" || request.op == "submitOwnDeviceContent" {
		if !validHexID(request.recipientID, 64) || !validHexID(request.recipientDeviceID, 64) || request.expiresAtMS <= 0 {
			return errRelaySessionDenied
		}
		ciphertext, err := decodeRelayMailboxCiphertext(request.ciphertext)
		if err != nil {
			return err
		}
		if len(ciphertext) > relayOwnDeviceSyncPacketLimit {
			return errRelaySessionDenied
		}
		sequence, err := mailbox.submit(ctx, binding, credential, relayDeviceSubmission{
			RecipientID: request.recipientID, RecipientDeviceID: request.recipientDeviceID, EnvelopeID: storedID,
			ExpiresAt: time.UnixMilli(request.expiresAtMS), Ciphertext: ciphertext, RouteRevision: request.routeRevision,
		})
		if err != nil {
			return err
		}
		return reply(map[string]string{"sequence": strconv.FormatUint(sequence, 10)})
	}
	if !validHexID(request.senderID, 64) || !validHexID(request.senderDeviceID, 64) {
		return errRelaySessionDenied
	}
	key := relaypolicy.DeviceEnvelopeKey{SenderID: request.senderID, SenderDeviceID: request.senderDeviceID, EnvelopeID: storedID}
	if request.op == "acknowledgeOwnDeviceSync" || request.op == "acknowledgeOwnDeviceContent" {
		if !validHexID(request.digest, 64) {
			return errRelaySessionDenied
		}
		var digest [32]byte
		if _, err := hex.Decode(digest[:], []byte(request.digest)); err != nil {
			return err
		}
		if err := mailbox.acknowledge(ctx, binding, credential, key, digest); err != nil {
			return err
		}
		return reply(map[string]bool{"ok": true})
	}
	return mailbox.dispatch(ctx, binding, credential, key, func(handoff context.Context, ciphertext []byte, expires time.Time) error {
		return relayMailboxHandoff(handoff, controller, func() error {
			return reply(relayMailboxCiphertextReply{Ciphertext: ciphertext, ExpiresAtMS: expires.UnixMilli()})
		})
	})
}
