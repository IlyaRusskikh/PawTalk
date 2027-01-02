package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"net/http"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// Reverse receipts have one opaque, bounded route for every encrypted event
// kind. The stock v4 gate and limits remain disabled until native privacy,
// all-device outcome and Host reset/restore qualification are complete.
func (handler *relayMailboxHTTPHandler) handleOpaqueFriendReceiptHTTP(ctx context.Context,
	controller *http.ResponseController, request relayMailboxHTTPRequest, binding [32]byte,
	credential string, reply func(any) error) error {
	mailbox := handler.mailbox
	if !mailbox.qualifiedOpaqueFriendCapacity() || mailbox.gate == nil || !relayPreacceptAuthorityProtocol(mailbox.gate.authority.protocol) {
		return relaypolicy.ErrOpaqueFriendDenied
	}
	switch request.op {
	case "submitOpaqueFriendReceipt":
		ciphertext, err := decodeRelayMailboxCiphertext(request.ciphertext)
		if err != nil {
			return err
		}
		sequence, err := mailbox.submitOpaqueFriendReceipt(ctx, binding, credential,
			relayOpaqueFriendReceiptSubmission{RecipientID: request.recipientID,
				RecipientDeviceID: request.recipientDeviceID, EventID: request.requestID,
				ReceiptID: request.envelopeID, ExpiresAt: time.UnixMilli(request.expiresAtMS),
				Ciphertext: ciphertext})
		if err != nil {
			return err
		}
		return reply(struct {
			Sequence string `json:"sequence"`
		}{Sequence: strconv.FormatUint(sequence, 10)})
	case "pendingOpaqueFriendReceipt":
		scope := relayInboxScope(binding, credential)
		after, err := handler.opaqueFriendReceiptCursors.resolve(request.cursor, scope)
		if err != nil {
			return err
		}
		return mailbox.discoverOpaqueFriendReceipts(ctx, binding, credential, after,
			replyMailboxPage[relaypolicy.OpaqueFriendReceiptCursor, relayPendingOpaqueFriendReceipt](
				&handler.opaqueFriendReceiptCursors, scope, controller, reply))
	case "fetchOpaqueFriendReceipt":
		return mailbox.fetchOpaqueFriendReceipt(ctx, binding, credential, request.senderID,
			request.requestID, request.envelopeID, func(handoff context.Context, bytes []byte, expires time.Time) error {
				if len(bytes) == 0 || len(bytes) > relayMailboxCiphertextLimit {
					return relaypolicy.ErrOpaqueFriendDenied
				}
				return relayMailboxHandoff(handoff, controller, func() error {
					return reply(relayMailboxCiphertextReply{Ciphertext: bytes, ExpiresAtMS: expires.UnixMilli()})
				})
			})
	case "ackOpaqueFriendReceipt":
		if !validHexID(request.digest, 64) {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		var digest [32]byte
		if _, err := hex.Decode(digest[:], []byte(request.digest)); err != nil {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		return mailbox.acknowledgeOpaqueFriendReceipt(ctx, binding, credential, request.senderID,
			request.requestID, request.envelopeID, digest, func(handoff context.Context) error {
				return relayMailboxHandoff(handoff, controller, func() error {
					return reply(map[string]bool{"ok": true})
				})
			})
	}
	return relaypolicy.ErrOpaqueFriendDenied
}

type relayOpaqueFriendReceiptSubmission struct {
	RecipientID, RecipientDeviceID string
	EventID, ReceiptID             string
	ExpiresAt                      time.Time
	Ciphertext                     []byte
}

type relayPendingOpaqueFriendReceipt struct {
	SenderID       string `json:"senderId"`
	SenderDeviceID string `json:"senderDeviceId"`
	RequestID      string `json:"requestId"`
	ReceiptID      string `json:"envelopeId"`
	ExpiresAtMS    int64  `json:"expiresAtMs"`
}

func (mailbox relayDeviceMailbox) submitOpaqueFriendReceipt(ctx context.Context, binding [32]byte,
	credential string, input relayOpaqueFriendReceiptSubmission) (uint64, error) {
	if mailbox.gate == nil || !relayPreacceptAuthorityProtocol(mailbox.gate.authority.protocol) || !mailbox.qualifiedOpaqueFriendCapacity() ||
		mailbox.broker == nil || mailbox.friendRequests == nil || mailbox.signalPreKeys == nil ||
		binding == [32]byte{} || !validHexID(input.RecipientID, 64) ||
		!validHexID(input.RecipientDeviceID, 64) || !validHexID(input.EventID, 64) ||
		!validHexID(input.ReceiptID, 64) || len(input.Ciphertext) == 0 ||
		!input.ExpiresAt.Equal(time.UnixMilli(input.ExpiresAt.UnixMilli())) {
		return 0, relaypolicy.ErrOpaqueFriendDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return 0, err
	}
	defer release()
	var envelope relaypolicy.OpaqueFriendReceiptEnvelope
	var publishUntil time.Time
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestReceive)
		if err != nil || session.Claim.ProfileID == input.RecipientID || gate.pausedIngress != nil {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		now := gate.clock()
		address := relaypolicy.DeviceEnvelopeAddress{DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{
			SenderID: session.Claim.ProfileID, SenderDeviceID: session.Claim.DeviceID,
			EnvelopeID: input.ReceiptID}, RecipientID: input.RecipientID,
			RecipientDeviceID: input.RecipientDeviceID}
		rosterUntil, err := directRouteRosterDeadline(ctx, tx, gate.authority.scope, address, now)
		if err != nil {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		sender, err := loadRelayRoster(ctx, tx, gate.authority.scope, session.Claim.ProfileID)
		if err != nil || sender.quarantined || sender.head != session.Claim.RosterHead {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		if check := gate.checkNewGrantWork(ctx, tx, now); check != nil {
			if err := check(session.Claim.ProfileID, input.RecipientID); err != nil {
				return err
			}
		}
		envelope = relaypolicy.OpaqueFriendReceiptEnvelope{EventID: input.EventID,
			ReceiptID: input.ReceiptID, SenderID: session.Claim.ProfileID,
			SenderDeviceID: session.Claim.DeviceID, SenderGrantID: session.GrantID,
			RecipientID: input.RecipientID, RecipientDeviceID: input.RecipientDeviceID,
			ExpiresAt: input.ExpiresAt, Ciphertext: input.Ciphertext}
		if _, duplicate, err := relaypolicy.ReserveOpaqueFriendReceipt(ctx, tx, gate.authority.scope,
			now, *mailbox.opaqueFriendLimits, envelope); err != nil {
			return err
		} else if !duplicate {
			if err := mailbox.checkOpaqueFriendQueuedReservation(ctx, tx, gate.authority.scope); err != nil {
				return err
			}
		}
		publishUntil = earlierRelayDeadline(time.UnixMilli(session.ExpiresMS), rosterUntil)
		publishUntil = earlierRelayDeadline(publishUntil, input.ExpiresAt)
		if !publishUntil.After(now) {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
	})
	if err != nil {
		return 0, err
	}
	publish, cancel := context.WithTimeout(held, publishUntil.Sub(gate.clock()))
	defer cancel()
	return relaypolicy.PublishOpaqueFriendReceipt(publish, gate.authority.db, mailbox.opaqueBroker(),
		gate.authority.scope, gate.clock, envelope.EventID, envelope.SenderGrantID, envelope.Ciphertext)
}

func (mailbox relayDeviceMailbox) discoverOpaqueFriendReceipts(ctx context.Context, binding [32]byte,
	credential string, after relaypolicy.OpaqueFriendReceiptCursor,
	send func(context.Context, []relayPendingOpaqueFriendReceipt, *relaypolicy.OpaqueFriendReceiptCursor) error) error {
	if mailbox.gate == nil || !relayPreacceptAuthorityProtocol(mailbox.gate.authority.protocol) || !mailbox.qualifiedOpaqueFriendCapacity() ||
		mailbox.broker == nil || mailbox.signalPreKeys == nil || binding == [32]byte{} || send == nil {
		return relaypolicy.ErrOpaqueFriendDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	var items []relayPendingOpaqueFriendReceipt
	var next *relaypolicy.OpaqueFriendReceiptCursor
	var deadline time.Time
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestSubmit)
		if err != nil {
			return err
		}
		now := gate.clock()
		roster, err := loadRelayRoster(ctx, tx, gate.authority.scope, session.Claim.ProfileID)
		if err != nil || roster.quarantined || roster.head != session.Claim.RosterHead ||
			roster.proof.Record.ExpiresMS <= now.UnixMilli() {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		listed, cursor, err := relaypolicy.ListOpaqueFriendReceiptsForDevice(ctx, tx, gate.authority.scope,
			now, session.Claim.ProfileID, session.Claim.DeviceID, session.GrantID, after)
		if err != nil {
			return err
		}
		deadline = earlierRelayDeadline(time.UnixMilli(session.ExpiresMS),
			time.UnixMilli(roster.proof.Record.ExpiresMS))
		items = make([]relayPendingOpaqueFriendReceipt, 0, len(listed))
		for _, row := range listed {
			address := relaypolicy.DeviceEnvelopeAddress{DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{
				SenderID: row.SenderID, SenderDeviceID: row.SenderDeviceID, EnvelopeID: row.ReceiptID},
				RecipientID: session.Claim.ProfileID, RecipientDeviceID: session.Claim.DeviceID}
			rosterUntil, err := directRouteRosterDeadline(ctx, tx, gate.authority.scope, address, now)
			if err != nil || row.ExpiresAt.After(rosterUntil) {
				return relaypolicy.ErrOpaqueFriendDenied
			}
			deadline = earlierRelayDeadline(deadline, row.ExpiresAt)
			items = append(items, relayPendingOpaqueFriendReceipt{row.SenderID, row.SenderDeviceID,
				row.EventID, row.ReceiptID, row.ExpiresAt.UnixMilli()})
		}
		next = cursor
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
	})
	if err != nil {
		return err
	}
	handoff, cancel := context.WithTimeout(held, deadline.Sub(gate.clock()))
	defer cancel()
	if err := handoff.Err(); err != nil {
		return err
	}
	if err := send(handoff, items, next); err != nil {
		return err
	}
	return handoff.Err()
}

func (mailbox relayDeviceMailbox) fetchOpaqueFriendReceipt(ctx context.Context, binding [32]byte,
	credential, senderID, eventID, receiptID string,
	send func(context.Context, []byte, time.Time) error) error {
	if mailbox.gate == nil || !relayPreacceptAuthorityProtocol(mailbox.gate.authority.protocol) || !mailbox.qualifiedOpaqueFriendCapacity() ||
		mailbox.broker == nil || mailbox.signalPreKeys == nil || binding == [32]byte{} ||
		!validHexID(senderID, 64) || !validHexID(eventID, 64) || !validHexID(receiptID, 64) || send == nil {
		return relaypolicy.ErrOpaqueFriendDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	load := func() (relaypolicy.OpaqueFriendReceiptRecord, time.Time, error) {
		var row relaypolicy.OpaqueFriendReceiptRecord
		var until time.Time
		err := gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
			if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
				return err
			}
			session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestSubmit)
			if err != nil {
				return err
			}
			row, err = relaypolicy.ReadOpaqueFriendReceiptForDevice(ctx, tx, gate.authority.scope,
				gate.clock(), session.Claim.ProfileID, session.Claim.DeviceID, session.GrantID, eventID)
			if err != nil || row.ReceiptID != receiptID || row.SenderID != senderID || row.Acknowledged {
				return relaypolicy.ErrOpaqueFriendDenied
			}
			if row.CiphertextBytes <= 0 || row.CiphertextBytes > mailbox.opaqueFriendLimits.MaxEnvelopeBytes ||
				row.CiphertextBytes > relayMailboxCiphertextLimit {
				return relaypolicy.ErrOpaqueFriendJournal
			}
			address := relaypolicy.DeviceEnvelopeAddress{DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{
				SenderID: row.SenderID, SenderDeviceID: row.SenderDeviceID, EnvelopeID: row.ReceiptID},
				RecipientID: row.RecipientID, RecipientDeviceID: row.RecipientDeviceID}
			rosterUntil, err := directRouteRosterDeadline(ctx, tx, gate.authority.scope, address, gate.clock())
			if err != nil || row.ExpiresAt.After(rosterUntil) {
				return relaypolicy.ErrOpaqueFriendDenied
			}
			until = earlierRelayDeadline(time.UnixMilli(session.ExpiresMS), rosterUntil)
			return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
		})
		return row, until, err
	}
	row, until, err := load()
	if err != nil {
		return err
	}
	key, err := relaypolicy.OpaqueFriendReceiptBrokerKey(gate.authority.scope, row.ReceiptID)
	if err != nil {
		return err
	}
	broker := mailbox.opaqueBroker()
	if broker == nil {
		return relaypolicy.ErrOpaqueFriendDenied
	}
	stored, err := broker.Get(held, key, row.Sequence, row.CiphertextBytes)
	if err != nil || stored == nil || stored.Sequence != row.Sequence ||
		int64(len(stored.Ciphertext)) != row.CiphertextBytes ||
		!stored.ExpiresAt.Equal(row.ExpiresAt) || sha256.Sum256(stored.Ciphertext) != row.Digest {
		return relaypolicy.ErrOpaqueFriendJournal
	}
	current, currentUntil, err := load()
	if err != nil || current != row {
		return relaypolicy.ErrOpaqueFriendDenied
	}
	until = earlierRelayDeadline(until, currentUntil)
	until = earlierRelayDeadline(until, row.ExpiresAt)
	handoff, cancel := context.WithTimeout(held, until.Sub(gate.clock()))
	defer cancel()
	if err := handoff.Err(); err != nil {
		return err
	}
	if err := send(handoff, stored.Ciphertext, row.ExpiresAt); err != nil {
		return err
	}
	return handoff.Err()
}

func (mailbox relayDeviceMailbox) acknowledgeOpaqueFriendReceipt(ctx context.Context, binding [32]byte,
	credential, senderID, eventID, receiptID string, digest [32]byte,
	send func(context.Context) error) error {
	if mailbox.gate == nil || !relayPreacceptAuthorityProtocol(mailbox.gate.authority.protocol) || !mailbox.qualifiedOpaqueFriendCapacity() ||
		mailbox.broker == nil || mailbox.signalPreKeys == nil || binding == [32]byte{} ||
		!validHexID(senderID, 64) || !validHexID(eventID, 64) || !validHexID(receiptID, 64) ||
		digest == [32]byte{} || send == nil {
		return relaypolicy.ErrOpaqueFriendDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	var until time.Time
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestSubmit)
		if err != nil {
			return err
		}
		row, err := relaypolicy.ReadOpaqueFriendReceiptForDevice(ctx, tx, gate.authority.scope,
			gate.clock(), session.Claim.ProfileID, session.Claim.DeviceID, session.GrantID, eventID)
		if err != nil || row.ReceiptID != receiptID || row.SenderID != senderID || row.Digest != digest {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		address := relaypolicy.DeviceEnvelopeAddress{DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{
			SenderID: row.SenderID, SenderDeviceID: row.SenderDeviceID, EnvelopeID: row.ReceiptID},
			RecipientID: row.RecipientID, RecipientDeviceID: row.RecipientDeviceID}
		rosterUntil, err := directRouteRosterDeadline(ctx, tx, gate.authority.scope, address, gate.clock())
		if err != nil || row.ExpiresAt.After(rosterUntil) {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		until = earlierRelayDeadline(time.UnixMilli(session.ExpiresMS), rosterUntil)
		until = earlierRelayDeadline(until, row.ExpiresAt)
		if err := relaypolicy.AcknowledgeOpaqueFriendReceiptTransport(ctx, tx, gate.authority.scope,
			gate.clock(), session.Claim.ProfileID, session.Claim.DeviceID, session.GrantID,
			eventID, digest); err != nil {
			return err
		}
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
	})
	if err != nil {
		return err
	}
	handoff, cancel := context.WithTimeout(held, until.Sub(gate.clock()))
	defer cancel()
	if err := handoff.Err(); err != nil {
		return err
	}
	if err := send(handoff); err != nil {
		return err
	}
	return handoff.Err()
}
