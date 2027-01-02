package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"net/http"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// Every operation shares the same opaque transport regardless of the encrypted
// deadline-shortening or withdrawal kind. Stock mailbox construction leaves the
// v4 limits unset, so no request can enter this route before qualification.
func (handler *relayMailboxHTTPHandler) handleOpaqueFriendEventHTTP(ctx context.Context,
	controller *http.ResponseController, request relayMailboxHTTPRequest, binding [32]byte,
	credential string, reply func(any) error) error {
	mailbox := handler.mailbox
	if !mailbox.qualifiedOpaqueFriendCapacity() || mailbox.gate == nil ||
		!relayPreacceptAuthorityProtocol(mailbox.gate.authority.protocol) {
		return relaypolicy.ErrOpaqueFriendDenied
	}
	switch request.op {
	case "submitOpaqueFriendEvent":
		if !validHexID(request.recipientID, 64) || !validHexID(request.recipientDeviceID, 64) ||
			!validHexID(request.requestID, 64) || !validHexID(request.envelopeID, 64) ||
			request.expiresAtMS <= 0 || request.expiresAtMS > relayHostSafeInteger {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		ciphertext, err := decodeRelayMailboxCiphertext(request.ciphertext)
		if err != nil {
			return err
		}
		sequence, err := mailbox.submitOpaqueFriendEvent(ctx, binding, credential,
			relayOpaqueFriendSubmission{RecipientID: request.recipientID,
				RecipientDeviceID: request.recipientDeviceID, RequestID: request.requestID,
				EventID: request.envelopeID, Capability: request.opaqueBearer,
				ExpiresAt: time.UnixMilli(request.expiresAtMS), Ciphertext: ciphertext})
		if err != nil {
			return err
		}
		return reply(struct {
			Sequence string `json:"sequence"`
		}{Sequence: strconv.FormatUint(sequence, 10)})
	case "pendingOpaqueFriendEvent":
		scope := relayInboxScope(binding, credential)
		after, err := handler.opaqueFriendCursors.resolve(request.cursor, scope)
		if err != nil {
			return err
		}
		return mailbox.discoverOpaqueFriendEvents(ctx, binding, credential, after,
			replyMailboxPage[relaypolicy.OpaqueFriendPrototypeCursor, relayPendingOpaqueFriendEvent](
				&handler.opaqueFriendCursors, scope, controller, reply))
	case "fetchOpaqueFriendEvent":
		return mailbox.fetchOpaqueFriendEvent(ctx, binding, credential, request.senderID,
			request.envelopeID, func(handoff context.Context, bytes []byte, expires time.Time) error {
				if len(bytes) == 0 || len(bytes) > relayMailboxCiphertextLimit {
					return relaypolicy.ErrOpaqueFriendDenied
				}
				return relayMailboxHandoff(handoff, controller, func() error {
					return reply(relayMailboxCiphertextReply{Ciphertext: bytes, ExpiresAtMS: expires.UnixMilli()})
				})
			})
	case "ackOpaqueFriendEvent":
		if !validHexID(request.digest, 64) {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		var digest [32]byte
		if _, err := hex.Decode(digest[:], []byte(request.digest)); err != nil {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		return mailbox.acknowledgeOpaqueFriendEvent(ctx, binding, credential,
			request.senderID, request.envelopeID, digest, func(handoff context.Context) error {
				return relayMailboxHandoff(handoff, controller, func() error {
					return reply(map[string]bool{"ok": true})
				})
			})
	}
	return relaypolicy.ErrOpaqueFriendDenied
}

type relayOpaqueFriendSubmission struct {
	RecipientID, RecipientDeviceID string
	RequestID, EventID, Capability string
	ExpiresAt                      time.Time
	Ciphertext                     []byte
}

type relayPendingOpaqueFriendEvent struct {
	SenderID       string `json:"senderId"`
	SenderDeviceID string `json:"senderDeviceId"`
	RequestID      string `json:"requestId"`
	EventID        string `json:"eventId"`
	ExpiresAtMS    int64  `json:"expiresAtMs"`
}

type relayOpaqueFriendDelivery struct{ *relayFriendRequestDelivery }

func (delivery *relayOpaqueFriendDelivery) CheckRecipient(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, target relaypolicy.FriendRequestDeliveryTarget) (relaypolicy.FriendRequestRecipientAuthority, error) {
	authority, err := delivery.relayFriendRequestDelivery.CheckRecipient(ctx, tx, scope, target)
	if err != nil {
		return authority, err
	}
	var senderDevice string
	if err := tx.QueryRowContext(ctx, `SELECT sender_device_id FROM main.relay_friend_opaque_events
		WHERE relay_id=? AND generation_id=? AND event_id=? AND sender_id=?
		AND recipient_id=? AND recipient_device_id=?`, scope.RelayID, scope.GenerationID,
		target.RequestID, target.RequesterID, target.RecipientID, target.RecipientDeviceID).Scan(&senderDevice); err != nil {
		return relaypolicy.FriendRequestRecipientAuthority{}, relaypolicy.ErrOpaqueFriendDenied
	}
	gate := delivery.gate
	session, err := gate.runtime.resolveAuthorized(ctx, tx, delivery.credential, delivery.binding, relayRequestReceive)
	if err != nil {
		return relaypolicy.FriendRequestRecipientAuthority{}, err
	}
	roster, err := loadRelayRoster(ctx, tx, scope, target.RecipientID)
	if err != nil || roster.quarantined || roster.head != session.Claim.RosterHead {
		return relaypolicy.FriendRequestRecipientAuthority{}, relaypolicy.ErrOpaqueFriendDenied
	}
	address := relaypolicy.DeviceEnvelopeAddress{DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{
		SenderID: target.RequesterID, SenderDeviceID: senderDevice, EnvelopeID: target.RequestID},
		RecipientID: target.RecipientID, RecipientDeviceID: target.RecipientDeviceID}
	until, err := directRouteRosterDeadline(ctx, tx, scope, address, gate.clock())
	if err != nil {
		return relaypolicy.FriendRequestRecipientAuthority{}, relaypolicy.ErrOpaqueFriendDenied
	}
	authority.ExpiresAt = earlierRelayDeadline(authority.ExpiresAt, until)
	return authority, nil
}

// submitOpaqueFriendEvent admits only a caller with a current exact-device
// capability. The Relay never receives the encrypted semantic kind. The Host
// authority projection covers capability changes; event rows are payload
// state, held under the room effect fence through broker publication.
func (mailbox relayDeviceMailbox) submitOpaqueFriendEvent(ctx context.Context, binding [32]byte,
	credential string, input relayOpaqueFriendSubmission) (uint64, error) {
	return mailbox.submitOpaqueFriendEventWithMode(ctx, binding, credential, input, false)
}

// Private until the protocol-8 Host floor, receive path, full audience and
// native privacy checks qualify. Its wire response will be identical to the
// generic opaque event response; no semantic kind is passed to Relay.
func (mailbox relayDeviceMailbox) submitFriendDecisionV7MarkedEvent(ctx context.Context,
	binding [32]byte, credential string, input relayOpaqueFriendSubmission) (uint64, error) {
	return mailbox.submitOpaqueFriendEventWithMode(ctx, binding, credential, input, true)
}

func (mailbox relayDeviceMailbox) submitOpaqueFriendEventWithMode(ctx context.Context,
	binding [32]byte, credential string, input relayOpaqueFriendSubmission, markedF7 bool) (uint64, error) {
	if ctx == nil || ctx.Err() != nil || mailbox.gate == nil ||
		mailbox.broker == nil || mailbox.friendRequests == nil || mailbox.signalPreKeys == nil ||
		binding == [32]byte{} || !validHexID(input.RecipientID, 64) ||
		!validHexID(input.RecipientDeviceID, 64) || !validHexID(input.RequestID, 64) ||
		!validHexID(input.EventID, 64) ||
		len(input.Ciphertext) == 0 || !input.ExpiresAt.Equal(time.UnixMilli(input.ExpiresAt.UnixMilli())) {
		return 0, relaypolicy.ErrOpaqueFriendDenied
	}
	broker := mailbox.opaqueBroker()
	if broker == nil {
		return 0, relaypolicy.ErrOpaqueFriendDenied
	}
	if markedF7 {
		if mailbox.gate.authority.protocol != 8 || !mailbox.friendDecisionV7Qualified ||
			len(mailbox.friendDecisionHostKey) != 32 || !mailbox.qualifiedOpaqueFriendCapacityBase() {
			return 0, relaypolicy.ErrOpaqueFriendDenied
		}
	} else if !relayPreacceptAuthorityProtocol(mailbox.gate.authority.protocol) ||
		!mailbox.qualifiedOpaqueFriendCapacity() {
		return 0, relaypolicy.ErrOpaqueFriendDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return 0, err
	}
	defer release()
	var envelope relaypolicy.OpaqueFriendEnvelope
	var publishUntil time.Time
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestSubmit)
		if err != nil || session.Claim.ProfileID == input.RecipientID || gate.pausedIngress != nil {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		now := gate.clock()
		address := relaypolicy.DeviceEnvelopeAddress{DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{
			SenderID: session.Claim.ProfileID, SenderDeviceID: session.Claim.DeviceID,
			EnvelopeID: input.EventID}, RecipientID: input.RecipientID, RecipientDeviceID: input.RecipientDeviceID}
		rosterUntil, err := directRouteRosterDeadline(ctx, tx, gate.authority.scope, address, now)
		if err != nil {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		sender, err := loadRelayRoster(ctx, tx, gate.authority.scope, session.Claim.ProfileID)
		if err != nil || sender.head != session.Claim.RosterHead {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		if check := gate.checkNewGrantWork(ctx, tx, now); check != nil {
			if err := check(session.Claim.ProfileID, input.RecipientID); err != nil {
				return err
			}
		}
		envelope = relaypolicy.OpaqueFriendEnvelope{SenderID: session.Claim.ProfileID,
			SenderDeviceID: session.Claim.DeviceID, SenderGrantID: session.GrantID,
			RecipientID: input.RecipientID, RecipientDeviceID: input.RecipientDeviceID,
			RequestID: input.RequestID, EventID: input.EventID, Capability: input.Capability,
			ExpiresAt: input.ExpiresAt, Ciphertext: input.Ciphertext}
		limits := *mailbox.opaqueFriendLimits
		if markedF7 {
			limits, err = currentFriendDecisionV7MarkedSendLimits(ctx, tx, gate.authority,
				mailbox.friendDecisionHostScope, mailbox.friendDecisionHostKey, session, input,
				now, limits)
			if err != nil {
				return relaypolicy.ErrOpaqueFriendDenied
			}
		} else {
			// Generic send cannot bypass an F7 decision/holder recheck.
			if err := genericOpaqueFriendBearerAllowed(ctx, tx, gate.authority.scope,
				gate.authority.protocol, input.Capability); err != nil {
				return err
			}
		}
		if _, duplicate, err := relaypolicy.ReserveOpaqueFriendPrototypeEvent(ctx, tx, gate.authority.scope,
			now, limits, envelope); err != nil {
			return err
		} else if !duplicate {
			var capacityErr error
			if markedF7 {
				capacityErr = mailbox.checkOpaqueFriendQueuedReservationBase(ctx, tx, gate.authority.scope)
			} else {
				capacityErr = mailbox.checkOpaqueFriendQueuedReservation(ctx, tx, gate.authority.scope)
			}
			if capacityErr != nil {
				return capacityErr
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
	return relaypolicy.PublishOpaqueFriendPrototypeEvent(publish, gate.authority.db, broker,
		gate.authority.scope, gate.clock, envelope.EventID, envelope.Ciphertext)
}

func genericOpaqueFriendBearerAllowed(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, protocol int, bearer string) error {
	if ctx == nil || ctx.Err() != nil || tx == nil {
		return relaypolicy.ErrOpaqueFriendDenied
	}
	if protocol < 8 {
		return nil
	}
	digest, err := opaqueFriendBearerDigest(bearer)
	if err != nil {
		return relaypolicy.ErrOpaqueFriendDenied
	}
	marked, err := relaypolicy.FriendDecisionV7LeaseMarkerPresent(ctx, tx, scope, digest)
	if err != nil || marked {
		return relaypolicy.ErrOpaqueFriendDenied
	}
	return nil
}

func (mailbox relayDeviceMailbox) discoverOpaqueFriendEvents(ctx context.Context, binding [32]byte,
	credential string, after relaypolicy.OpaqueFriendPrototypeCursor,
	send func(context.Context, []relayPendingOpaqueFriendEvent, *relaypolicy.OpaqueFriendPrototypeCursor) error) error {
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
	var items []relayPendingOpaqueFriendEvent
	var next *relaypolicy.OpaqueFriendPrototypeCursor
	var deadline time.Time
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestReceive)
		if err != nil {
			return err
		}
		now := gate.clock()
		roster, err := loadRelayRoster(ctx, tx, gate.authority.scope, session.Claim.ProfileID)
		if err != nil || roster.quarantined || roster.head != session.Claim.RosterHead ||
			roster.proof.Record.ExpiresMS <= now.UnixMilli() {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		listed, cursor, err := relaypolicy.ListOpaqueFriendPrototypeEventsForDevice(ctx, tx, gate.authority.scope,
			now, session.Claim.ProfileID, session.Claim.DeviceID, session.GrantID, after)
		if err != nil {
			return err
		}
		deadline = earlierRelayDeadline(time.UnixMilli(session.ExpiresMS),
			time.UnixMilli(roster.proof.Record.ExpiresMS))
		items = make([]relayPendingOpaqueFriendEvent, 0, len(listed))
		for _, row := range listed {
			address := relaypolicy.DeviceEnvelopeAddress{DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{
				SenderID: row.SenderID, SenderDeviceID: row.SenderDeviceID, EnvelopeID: row.EventID},
				RecipientID: session.Claim.ProfileID, RecipientDeviceID: session.Claim.DeviceID}
			rosterUntil, err := directRouteRosterDeadline(ctx, tx, gate.authority.scope, address, now)
			if err != nil || row.ExpiresAt.After(rosterUntil) {
				return relaypolicy.ErrOpaqueFriendDenied
			}
			deadline = earlierRelayDeadline(deadline, row.ExpiresAt)
			items = append(items, relayPendingOpaqueFriendEvent{row.SenderID, row.SenderDeviceID,
				row.RequestID, row.EventID, row.ExpiresAt.UnixMilli()})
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

func (mailbox relayDeviceMailbox) fetchOpaqueFriendEvent(ctx context.Context, binding [32]byte,
	credential, senderID, eventID string, send func(context.Context, []byte, time.Time) error) error {
	if mailbox.gate == nil || !relayPreacceptAuthorityProtocol(mailbox.gate.authority.protocol) || !mailbox.qualifiedOpaqueFriendCapacity() ||
		mailbox.broker == nil || mailbox.signalPreKeys == nil || binding == [32]byte{} ||
		!validHexID(senderID, 64) || !validHexID(eventID, 64) || send == nil {
		return relaypolicy.ErrOpaqueFriendDenied
	}
	gate := mailbox.gate
	delivery := &relayOpaqueFriendDelivery{relayFriendRequestDelivery: &relayFriendRequestDelivery{
		gate: gate, binding: binding, credential: credential}}
	err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestReceive)
		if err != nil {
			return err
		}
		delivery.target = relaypolicy.FriendRequestDeliveryTarget{RequesterID: senderID, RequestID: eventID,
			RecipientID: session.Claim.ProfileID, RecipientDeviceID: session.Claim.DeviceID, RequireAddress: true}
		_, err = delivery.CheckRecipient(ctx, tx, gate.authority.scope, delivery.target)
		return err
	})
	if err != nil {
		return err
	}
	return relaypolicy.DispatchOpaqueFriendPrototypeEvent(ctx, gate.authority.db, mailbox.opaqueBroker(),
		delivery, gate.authority.scope, gate.clock, delivery.target, send)
}

func (mailbox relayDeviceMailbox) acknowledgeOpaqueFriendEvent(ctx context.Context, binding [32]byte,
	credential, senderID, eventID string, digest [32]byte, send func(context.Context) error) error {
	if mailbox.gate == nil || !relayPreacceptAuthorityProtocol(mailbox.gate.authority.protocol) || !mailbox.qualifiedOpaqueFriendCapacity() ||
		mailbox.broker == nil || mailbox.signalPreKeys == nil || binding == [32]byte{} ||
		!validHexID(senderID, 64) || !validHexID(eventID, 64) || digest == [32]byte{} || send == nil {
		return relaypolicy.ErrOpaqueFriendDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	var deadline time.Time
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestReceive)
		if err != nil {
			return err
		}
		target := relaypolicy.FriendRequestDeliveryTarget{RequesterID: senderID, RequestID: eventID,
			RecipientID: session.Claim.ProfileID, RecipientDeviceID: session.Claim.DeviceID, RequireAddress: true}
		delivery := &relayOpaqueFriendDelivery{relayFriendRequestDelivery: &relayFriendRequestDelivery{
			gate: gate, binding: binding, credential: credential, target: target, observation: &observation}}
		basis, err := delivery.CheckRecipient(ctx, tx, gate.authority.scope, target)
		if err != nil {
			return err
		}
		var expiresMS int64
		if err := tx.QueryRowContext(ctx, `SELECT expires_at_ms FROM main.relay_friend_opaque_events
			WHERE relay_id=? AND generation_id=? AND event_id=?`, gate.authority.scope.RelayID,
			gate.authority.scope.GenerationID, eventID).Scan(&expiresMS); err != nil {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		deadline = earlierRelayDeadline(basis.ExpiresAt, time.UnixMilli(expiresMS))
		if err := relaypolicy.AcknowledgeOpaqueFriendPrototypeTransport(ctx, tx, gate.authority.scope,
			gate.clock(), target, session.GrantID, digest); err != nil {
			return err
		}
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
	if err := send(handoff); err != nil {
		return err
	}
	return handoff.Err()
}
