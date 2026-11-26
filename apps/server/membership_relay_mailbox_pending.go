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
	binding    [32]byte
	credential [32]byte
}

type relayInboxCursor struct {
	scope relayInboxCursorScope
	key   relaypolicy.DeviceEnvelopeKey
	until time.Time
}

type relayInboxCursors struct {
	mu      sync.Mutex
	entries map[string]relayInboxCursor
}

func (cursors *relayInboxCursors) resolve(token *string, scope relayInboxCursorScope) (relaypolicy.DeviceEnvelopeKey, error) {
	if token == nil {
		return relaypolicy.DeviceEnvelopeKey{}, nil
	}
	if !validHexID(*token, 64) {
		return relaypolicy.DeviceEnvelopeKey{}, errRelaySessionDenied
	}
	cursors.mu.Lock()
	defer cursors.mu.Unlock()
	entry, ok := cursors.entries[*token]
	if !ok || entry.scope != scope || !time.Now().Before(entry.until) {
		return relaypolicy.DeviceEnvelopeKey{}, errRelaySessionDenied
	}
	return entry.key, nil
}

func (cursors *relayInboxCursors) issue(scope relayInboxCursorScope, key relaypolicy.DeviceEnvelopeKey) (string, error) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	token := hex.EncodeToString(nonce[:])
	cursors.mu.Lock()
	defer cursors.mu.Unlock()
	if cursors.entries == nil {
		cursors.entries = make(map[string]relayInboxCursor)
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
	cursors.entries[token] = relayInboxCursor{scope: scope, key: key, until: now.Add(relayInboxCursorTTL)}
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
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayDirectReceive)
		if err != nil {
			return err
		}
		deadline = time.UnixMilli(session.ExpiresMS)
		candidates, err := relaypolicy.DeviceInboxCandidates(ctx, tx, gate.authority.scope,
			session.Claim.ProfileID, session.Claim.DeviceID, session.GrantID, after)
		if err != nil {
			return err
		}
		for _, candidate := range candidates {
			key := candidate.DeviceEnvelopeKey
			if !validHexID(key.SenderID, 64) || !validHexID(key.SenderDeviceID, 64) || !validHexID(key.EnvelopeID, 64) {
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
				items = append(items, relayPendingEnvelope{key.SenderID, key.SenderDeviceID, key.EnvelopeID, record.ExpiresAt.UnixMilli()})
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
