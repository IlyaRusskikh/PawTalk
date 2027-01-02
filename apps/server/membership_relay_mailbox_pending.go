package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayInboxMaxCursors = 1024
	relayInboxCursorTTL  = time.Minute
)

type relayInboxCursorScope struct {
	binding       [32]byte
	credential    [32]byte
	senderDevice  string
	routeRevision int64
}

type relayInboxCursor[K comparable] struct {
	scope relayInboxCursorScope
	key   K
	until time.Time
}

type relayInboxCursors[K comparable] struct {
	mu      sync.Mutex
	entries map[string]relayInboxCursor[K]
}

func (cursors *relayInboxCursors[K]) resolve(token *string, scope relayInboxCursorScope) (K, error) {
	var zero K
	if token == nil {
		return zero, nil
	}
	if !validHexID(*token, 64) {
		return zero, errRelaySessionDenied
	}
	cursors.mu.Lock()
	defer cursors.mu.Unlock()
	entry, ok := cursors.entries[*token]
	if !ok || entry.scope != scope || !time.Now().Before(entry.until) {
		return zero, errRelaySessionDenied
	}
	return entry.key, nil
}

func (cursors *relayInboxCursors[K]) issue(scope relayInboxCursorScope, key K) (string, error) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	token := hex.EncodeToString(nonce[:])
	cursors.mu.Lock()
	defer cursors.mu.Unlock()
	if cursors.entries == nil {
		cursors.entries = make(map[string]relayInboxCursor[K])
	}
	now := time.Now()
	oldestID := ""
	var oldest time.Time
	for id, entry := range cursors.entries {
		if !now.Before(entry.until) {
			delete(cursors.entries, id)
			continue
		}
		if entry.scope == scope && entry.key == key {
			return id, nil
		}
		if oldestID == "" || entry.until.Before(oldest) {
			oldestID, oldest = id, entry.until
		}
	}
	if len(cursors.entries) >= relayInboxMaxCursors {
		delete(cursors.entries, oldestID)
	}
	cursors.entries[token] = relayInboxCursor[K]{scope: scope, key: key, until: now.Add(relayInboxCursorTTL)}
	return token, nil
}

type relayPendingEnvelope struct {
	SenderID       string `json:"senderId"`
	SenderDeviceID string `json:"senderDeviceId"`
	EnvelopeID     string `json:"envelopeId"`
	ExpiresAtMS    int64  `json:"expiresAtMs"`
}

func (mailbox relayDeviceMailbox) discover(ctx context.Context, binding [32]byte, credential string,
	after relaypolicy.DeviceEnvelopeKey,
	send func(context.Context, []relayPendingEnvelope, *relaypolicy.DeviceEnvelopeKey) error) error {
	if binding == [32]byte{} || mailbox.gate == nil || mailbox.authorize == nil || send == nil {
		return errRelayDirectRouteDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	items := make([]relayPendingEnvelope, 0, relaypolicy.DeviceInboxPageLimit)
	var next *relaypolicy.DeviceEnvelopeKey
	var deadline time.Time
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, mailbox.receiveScope())
		if err != nil {
			return err
		}
		deadline = time.UnixMilli(session.ExpiresMS)
		var candidates []relaypolicy.DeviceInboxCandidate
		if mailbox.ownDeviceRevision != 0 {
			address := relaypolicy.DeviceEnvelopeAddress{
				DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{SenderID: session.Claim.ProfileID,
					SenderDeviceID: mailbox.ownDeviceSender},
				RecipientID: session.Claim.ProfileID, RecipientDeviceID: session.Claim.DeviceID,
			}
			route, routeErr := mailbox.ownDeviceRoute(ctx, tx, gate.authority.scope, address, gate.clock())
			if routeErr != nil || route.RecipientGrantID != session.GrantID {
				return errRelayDirectRouteDenied
			}
			deadline = earlierRelayDeadline(deadline, route.ExpiresAt)
			if mailbox.ownDeviceContent {
				candidates, err = relaypolicy.OwnDeviceContentInboxCandidates(ctx, tx, gate.authority.scope,
					session.Claim.ProfileID, session.Claim.DeviceID, session.GrantID, mailbox.ownDeviceSender, after)
			} else {
				candidates, err = relaypolicy.OwnDeviceInboxCandidates(ctx, tx, gate.authority.scope,
					session.Claim.ProfileID, session.Claim.DeviceID, session.GrantID, mailbox.ownDeviceSender, after)
			}
		} else {
			candidates, err = relaypolicy.DeviceInboxCandidates(ctx, tx, gate.authority.scope,
				session.Claim.ProfileID, session.Claim.DeviceID, session.GrantID, after)
		}
		if err != nil {
			return err
		}
		for _, candidate := range candidates {
			key := candidate.DeviceEnvelopeKey
			wireID := key.EnvelopeID
			if mailbox.ownDeviceRevision != 0 {
				var own bool
				wireID, own = ownDeviceWireEnvelopeID(wireID)
				if !own {
					return relaypolicy.ErrDeviceMailboxJournal
				}
			}
			if !validHexID(key.SenderID, 64) || !validHexID(key.SenderDeviceID, 64) || !validHexID(wireID, 64) {
				return relaypolicy.ErrDeviceMailboxJournal
			}
			if !candidate.Pending {
				continue
			}
			record, window, err := mailbox.checkDispatch(ctx, tx, binding, credential, key)
			if errors.Is(err, errRelayDirectRouteDenied) || errors.Is(err, relaypolicy.ErrDeviceEnvelopeUnavailable) {
				continue
			}
			if err != nil {
				return err
			}
			expires := earlierRelayDeadline(record.ExpiresAt, window)
			if record.Sequence != 0 && expires.After(gate.clock()) {
				deadline = earlierRelayDeadline(deadline, expires)
				items = append(items, relayPendingEnvelope{key.SenderID, key.SenderDeviceID, wireID, record.ExpiresAt.UnixMilli()})
			}
		}
		if len(candidates) == relaypolicy.DeviceInboxPageLimit {
			key := candidates[len(candidates)-1].DeviceEnvelopeKey
			next = &key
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
	if err := send(handoff, items, next); err != nil {
		return err
	}
	return handoff.Err()
}

func relayInboxScope(binding [32]byte, credential string) relayInboxCursorScope {
	return relayInboxCursorScope{binding: binding, credential: sha256.Sum256([]byte(credential))}
}
