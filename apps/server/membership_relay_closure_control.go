package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// This table is deliberately separate from the direct message/attachment
// mailbox. The Relay sees an opaque consent epoch and random ticket, never an
// episode, action, or friendship identifier. One immutable packet can be sent
// in each ordered direction of a revoked consent epoch.
const relayClosureControlSchema = `CREATE TABLE IF NOT EXISTS main.relay_closure_control (
	relay_id TEXT NOT NULL, generation_id TEXT NOT NULL,
	sender_id TEXT NOT NULL, sender_device_id TEXT NOT NULL,
	recipient_id TEXT NOT NULL, recipient_device_id TEXT NOT NULL,
	consent_digest TEXT NOT NULL, ticket TEXT NOT NULL,
	sender_grant_id TEXT NOT NULL, recipient_grant_id TEXT NOT NULL,
	expires_at_ms INTEGER NOT NULL, ciphertext BLOB NOT NULL, ciphertext_digest TEXT NOT NULL,
	acknowledged INTEGER NOT NULL DEFAULT 0 CHECK (acknowledged IN (0,1)),
	PRIMARY KEY (relay_id,generation_id,sender_id,sender_device_id,recipient_id,recipient_device_id,consent_digest),
	UNIQUE (relay_id,generation_id,ticket)
) STRICT, WITHOUT ROWID`

const (
	relayClosureControlMaxBytes   = 4096
	relayClosureControlMaxTTL     = 10 * time.Minute
	relayClosureControlMaxPending = 32
)

var errRelayClosureControlFull = errors.New("closure control ticket capacity exhausted")

type relayClosureControlTicket struct {
	SenderID       string `json:"senderId"`
	SenderDeviceID string `json:"senderDeviceId"`
	Ticket         string `json:"ticket"`
	ConsentDigest  string `json:"consentDigest"`
	ExpiresAtMS    int64  `json:"expiresAtMs"`
}

func ensureRelayClosureControl(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, relayClosureControlSchema); err != nil {
		return err
	}
	ok, err := relayStrictRouteTablePresent(ctx, tx, "relay_closure_control")
	if err != nil {
		return err
	}
	if !ok {
		return errRelayDirectRouteDenied
	}
	return nil
}

// The old signed consent offer and the exact installed-then-revoked route
// revisions are required. A newer consent epoch or reopened route cannot
// authorize an older ticket. This is a transport bound, not closure authority.
func closureControlRoute(ctx context.Context, tx *sql.Tx, mailbox relayDeviceMailbox,
	address relaypolicy.DeviceEnvelopeAddress, consentDigest string, now time.Time) (relayDirectRouteWindow, error) {
	denied := relayDirectRouteWindow{}
	if mailbox.directConsent == nil || !validRelayDirectPair(address) || !validHexID(consentDigest, 64) {
		return denied, errRelayDirectRouteDenied
	}
	scope := mailbox.gate.authority.scope
	first := relayDirectRoutePairDevice{address.SenderID, address.SenderDeviceID}
	second := relayDirectRoutePairDevice{address.RecipientID, address.RecipientDeviceID}
	direction := 0
	if first.ProfileID > second.ProfileID {
		first, second = second, first
		direction = 1
	}
	pair := relayDirectConsentPair{scope, first, second}
	if !pair.valid() {
		return denied, errRelayDirectRouteDenied
	}
	offer, err := loadRelayDirectConsentOfferByDigest(ctx, tx, scope, consentDigest)
	if err != nil || offer.Terms.pair() != pair {
		return denied, errRelayDirectRouteDenied
	}
	digest, err := offer.Terms.digest(mailbox.directConsent.limits.policy)
	if err != nil || digest != consentDigest {
		return denied, errRelayDirectRouteDenied
	}
	record, err := loadRelayDirectConsent(ctx, tx, pair)
	if err != nil || record.fence != offer.Terms.fence+1 || record.revocation == "" || record.digest != "" || record.confirmations != 0 {
		return denied, errRelayDirectRouteDenied
	}
	permissions, err := loadDirectRoutePair(ctx, tx, scope, directRoutePairAddresses(first, second))
	if err != nil {
		return denied, errRelayDirectRouteDenied
	}
	participants := [2]relayDirectRoutePairParticipant{offer.Terms.route.First, offer.Terms.route.Second}
	for i, p := range permissions {
		if !p.Revoked || p.Revision != offer.Terms.route.ExpectedRevisions[i]+2 ||
			p.SenderGrantID != participants[i].GrantID || p.RecipientGrantID != participants[1-i].GrantID ||
			p.ExpiresAtMS != offer.Terms.route.ExpiresAtMS {
			return denied, errRelayDirectRouteDenied
		}
	}
	deadline, err := directRouteRosterDeadline(ctx, tx, scope, address, now)
	if err != nil {
		return denied, errRelayDirectRouteDenied
	}
	deadline = earlierRelayDeadline(deadline, time.UnixMilli(offer.Terms.route.ExpiresAtMS))
	for _, p := range participants {
		exp, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), p.Device.ProfileID, p.GrantID)
		if err != nil {
			return denied, errRelayDirectRouteDenied
		}
		deadline = earlierRelayDeadline(deadline, time.UnixMilli(exp))
	}
	if !deadline.After(now) {
		return denied, errRelayDirectRouteDenied
	}
	return relayDirectRouteWindow{SenderGrantID: permissions[direction].SenderGrantID,
		RecipientGrantID: permissions[direction].RecipientGrantID, ExpiresAt: deadline, Revision: permissions[direction].Revision}, nil
}

func (mailbox relayDeviceMailbox) closureControlHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, credential string, binding [32]byte, reply func(any) error) error {
	if mailbox.closureControlCapacity <= 0 || mailbox.closureControlCapacity > 65536 || mailbox.gate == nil || mailbox.directConsent == nil || binding == [32]byte{} {
		return errRelayDirectRouteDenied
	}
	switch request.op {
	case "submitClosureControl":
		if !validHexID(request.recipientID, 64) || !validHexID(request.recipientDeviceID, 64) ||
			!validHexID(request.consentDigest, 64) || !validHexID(request.ticket, 64) || request.expiresAtMS <= 0 ||
			len(request.attachmentIDs) != 0 {
			return errRelayDirectRouteDenied
		}
		ciphertext, err := decodeRelayMailboxCiphertext(request.ciphertext)
		if err != nil || len(ciphertext) > relayClosureControlMaxBytes {
			return errRelayDirectRouteDenied
		}
		var result relayClosureControlTicket
		err = mailbox.gate.withCurrentCommitted(ctx, func(ctx context.Context, tx *sql.Tx) error {
			session, err := mailbox.gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayDirectSend)
			if err != nil {
				return err
			}
			now := mailbox.gate.clock()
			address := relaypolicy.DeviceEnvelopeAddress{DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{SenderID: session.Claim.ProfileID,
				SenderDeviceID: session.Claim.DeviceID}, RecipientID: request.recipientID, RecipientDeviceID: request.recipientDeviceID}
			route, err := closureControlRoute(ctx, tx, mailbox, address, request.consentDigest, now)
			if err != nil || session.GrantID != route.SenderGrantID || request.expiresAtMS <= now.UnixMilli() ||
				request.expiresAtMS > now.Add(relayClosureControlMaxTTL).UnixMilli() || request.expiresAtMS > route.ExpiresAt.UnixMilli() {
				return errRelayDirectRouteDenied
			}
			if err := ensureRelayClosureControl(ctx, tx); err != nil {
				return err
			}
			digest := sha256.Sum256(ciphertext)
			encoded := hex.EncodeToString(digest[:])
			var priorTicket, priorDigest string
			var priorExpiry int64
			var priorCipher []byte
			err = tx.QueryRowContext(ctx, `SELECT ticket,ciphertext_digest,expires_at_ms,ciphertext FROM main.relay_closure_control
				WHERE relay_id=? AND generation_id=? AND sender_id=? AND sender_device_id=? AND recipient_id=? AND recipient_device_id=? AND consent_digest=?`,
				mailbox.gate.authority.scope.RelayID, mailbox.gate.authority.scope.GenerationID, address.SenderID, address.SenderDeviceID, address.RecipientID, address.RecipientDeviceID, request.consentDigest).
				Scan(&priorTicket, &priorDigest, &priorExpiry, &priorCipher)
			if err == nil {
				if priorTicket != request.ticket || priorDigest != encoded || priorExpiry != request.expiresAtMS || !bytes.Equal(priorCipher, ciphertext) {
					return errRelayDirectRouteDenied
				}
			} else if errors.Is(err, sql.ErrNoRows) {
				var count int
				if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM main.relay_closure_control WHERE relay_id=? AND generation_id=? AND recipient_id=? AND recipient_device_id=? AND expires_at_ms>? AND acknowledged=0`,
					mailbox.gate.authority.scope.RelayID, mailbox.gate.authority.scope.GenerationID, address.RecipientID, address.RecipientDeviceID, now.UnixMilli()).Scan(&count); err != nil {
					return err
				}
				if count >= relayClosureControlMaxPending {
					return errRelayClosureControlFull
				}
				if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM main.relay_closure_control WHERE relay_id=? AND generation_id=?`,
					mailbox.gate.authority.scope.RelayID, mailbox.gate.authority.scope.GenerationID).Scan(&count); err != nil {
					return err
				}
				if count >= mailbox.closureControlCapacity {
					return errRelayClosureControlFull
				}
				_, err = tx.ExecContext(ctx, `INSERT INTO main.relay_closure_control
					(relay_id,generation_id,sender_id,sender_device_id,recipient_id,recipient_device_id,consent_digest,ticket,sender_grant_id,recipient_grant_id,expires_at_ms,ciphertext,ciphertext_digest)
					VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`, mailbox.gate.authority.scope.RelayID, mailbox.gate.authority.scope.GenerationID,
					address.SenderID, address.SenderDeviceID, address.RecipientID, address.RecipientDeviceID, request.consentDigest, request.ticket,
					route.SenderGrantID, route.RecipientGrantID, request.expiresAtMS, ciphertext, encoded)
				if err != nil {
					return errRelayDirectRouteDenied
				}
			} else {
				return err
			}
			result = relayClosureControlTicket{address.SenderID, address.SenderDeviceID, request.ticket, request.consentDigest, request.expiresAtMS}
			return nil
		}, nil)
		if err != nil {
			return err
		}
		return reply(result)
	case "pendingClosureControl", "fetchClosureControl", "ackClosureControl":
		if request.op != "pendingClosureControl" && (!validHexID(request.senderID, 64) || !validHexID(request.senderDeviceID, 64) ||
			!validHexID(request.ticket, 64) || !validHexID(request.consentDigest, 64)) {
			return errRelayDirectRouteDenied
		}
		var result any
		err := mailbox.gate.withCurrentCommitted(ctx, func(ctx context.Context, tx *sql.Tx) error {
			session, err := mailbox.gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayDirectReceive)
			if err != nil {
				return err
			}
			if err := ensureRelayClosureControl(ctx, tx); err != nil {
				return err
			}
			now := mailbox.gate.clock()
			scope := mailbox.gate.authority.scope
			if request.op == "pendingClosureControl" {
				rows, err := tx.QueryContext(ctx, `SELECT sender_id,sender_device_id,ticket,consent_digest,expires_at_ms FROM main.relay_closure_control
					WHERE relay_id=? AND generation_id=? AND recipient_id=? AND recipient_device_id=? AND recipient_grant_id=? AND expires_at_ms>? AND acknowledged=0
					ORDER BY expires_at_ms,ticket LIMIT ?`, scope.RelayID, scope.GenerationID, session.Claim.ProfileID, session.Claim.DeviceID, session.GrantID, now.UnixMilli(), relayClosureControlMaxPending)
				if err != nil {
					return err
				}
				candidates := make([]relayClosureControlTicket, 0)
				for rows.Next() {
					var item relayClosureControlTicket
					if err := rows.Scan(&item.SenderID, &item.SenderDeviceID, &item.Ticket, &item.ConsentDigest, &item.ExpiresAtMS); err != nil {
						return err
					}
					candidates = append(candidates, item)
				}
				if err := rows.Err(); err != nil {
					rows.Close()
					return err
				}
				if err := rows.Close(); err != nil {
					return err
				}
				items := make([]relayClosureControlTicket, 0, len(candidates))
				for _, item := range candidates {
					address := relaypolicy.DeviceEnvelopeAddress{DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{SenderID: item.SenderID, SenderDeviceID: item.SenderDeviceID},
						RecipientID: session.Claim.ProfileID, RecipientDeviceID: session.Claim.DeviceID}
					route, err := closureControlRoute(ctx, tx, mailbox, address, item.ConsentDigest, now)
					if err == nil && route.RecipientGrantID == session.GrantID && item.ExpiresAtMS <= route.ExpiresAt.UnixMilli() {
						items = append(items, item)
					}
				}
				result = map[string]any{"items": items}
				return nil
			}
			address := relaypolicy.DeviceEnvelopeAddress{DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{SenderID: request.senderID, SenderDeviceID: request.senderDeviceID},
				RecipientID: session.Claim.ProfileID, RecipientDeviceID: session.Claim.DeviceID}
			route, err := closureControlRoute(ctx, tx, mailbox, address, request.consentDigest, now)
			if err != nil || route.RecipientGrantID != session.GrantID {
				return errRelayDirectRouteDenied
			}
			var ciphertext []byte
			var digest string
			var expires int64
			var acknowledged int
			err = tx.QueryRowContext(ctx, `SELECT ciphertext,ciphertext_digest,expires_at_ms,acknowledged FROM main.relay_closure_control
				WHERE relay_id=? AND generation_id=? AND sender_id=? AND sender_device_id=? AND recipient_id=? AND recipient_device_id=? AND consent_digest=? AND ticket=? AND recipient_grant_id=?`,
				scope.RelayID, scope.GenerationID, address.SenderID, address.SenderDeviceID, address.RecipientID, address.RecipientDeviceID,
				request.consentDigest, request.ticket, session.GrantID).Scan(&ciphertext, &digest, &expires, &acknowledged)
			if err != nil || expires <= now.UnixMilli() || expires > route.ExpiresAt.UnixMilli() {
				return errRelayDirectRouteDenied
			}
			if request.op == "fetchClosureControl" {
				if acknowledged != 0 {
					return errRelayDirectRouteDenied
				}
				result = relayMailboxCiphertextReply{Ciphertext: ciphertext, ExpiresAtMS: expires}
				return nil
			}
			if !validHexID(request.digest, 64) || request.digest != digest {
				return errRelayDirectRouteDenied
			}
			// This only settles Relay storage. It never asserts that the peer
			// decrypted or applied the signed lifecycle closure.
			_, err = tx.ExecContext(ctx, `UPDATE main.relay_closure_control SET acknowledged=1 WHERE relay_id=? AND generation_id=? AND ticket=? AND recipient_id=? AND recipient_device_id=?`,
				scope.RelayID, scope.GenerationID, request.ticket, address.RecipientID, address.RecipientDeviceID)
			if err != nil {
				return err
			}
			result = map[string]bool{"ok": true}
			return nil
		}, nil)
		if err != nil {
			return err
		}
		return reply(result)
	default:
		return errRelayDirectRouteDenied
	}
}
