package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayGrantInventoryOffer byte = 4
	// This fixed page fits the existing private frame even with maximum-size
	// grant and profile IDs, a continuation, and the Windows attestation.
	relayGrantInventoryPageSize    = 8
	relayGrantInventoryCursorLimit = 408
	relayGrantInventoryCursorTTL   = time.Minute
)

type relayGrantInventoryPage struct {
	Version      int                               `json:"version"`
	ObservedAtMS int64                             `json:"observedAtMs"`
	Entries      []relaypolicy.GrantInventoryEntry `json:"entries"`
	Next         string                            `json:"next,omitempty"`
}

type relayGrantInventoryCursor struct {
	atMS, expiresMS int64
	after           relaypolicy.GrantInventoryKey
}

func relayGrantInventoryCursorMAC(secret [32]byte, binding relayHostBinding, head relayHostAuthorityHead, body []byte) ([]byte, error) {
	return relayHostMAC(secret, "pawtalk-relay-grant-inventory-cursor-v1", binding.Project, binding.RelayID,
		binding.Generation, binding.RuntimeID, strconv.FormatInt(head.Revision, 10), head.Operation, head.Digest,
		b64.EncodeToString(body))
}

func (gate *relayAuthorityGate) grantInventoryCursorMAC(head relayHostAuthorityHead, audience string, body []byte) ([]byte, error) {
	binding := gate.runtime.hostBinding(gate.project)
	if audience == "" {
		return relayGrantInventoryCursorMAC(gate.secret, binding, head, body)
	}
	return relayHostMAC(gate.secret, "pawtalk-relay-operator-inventory-cursor-v1", binding.Project, binding.RelayID,
		binding.Generation, binding.RuntimeID, strconv.FormatInt(head.Revision, 10), head.Operation, head.Digest,
		audience, b64.EncodeToString(body))
}

func (gate *relayAuthorityGate) grantInventoryCursor(head relayHostAuthorityHead, audience string, cursor relayGrantInventoryCursor) (string, error) {
	body := binary.BigEndian.AppendUint64(nil, uint64(cursor.atMS))
	body = binary.BigEndian.AppendUint64(body, uint64(cursor.expiresMS))
	body = append(body, byte(len(cursor.after.ProfileID)))
	body = append(body, cursor.after.ProfileID...)
	body = append(body, cursor.after.GrantID...)
	mac, err := gate.grantInventoryCursorMAC(head, audience, body)
	if err != nil {
		return "", err
	}
	return b64.EncodeToString(append(body, mac...)), nil
}

func (gate *relayAuthorityGate) openGrantInventoryCursor(encoded string, head relayHostAuthorityHead, audience string, nowMS int64) (relayGrantInventoryCursor, error) {
	if len(encoded) > relayGrantInventoryCursorLimit {
		return relayGrantInventoryCursor{}, errRelayHostObservationDenied
	}
	data, err := b64.Strict().DecodeString(encoded)
	if err != nil || len(data) < 19+sha256.Size || encoded != b64.EncodeToString(data) {
		return relayGrantInventoryCursor{}, errRelayHostObservationDenied
	}
	body, mac := data[:len(data)-sha256.Size], data[len(data)-sha256.Size:]
	expected, err := gate.grantInventoryCursorMAC(head, audience, body)
	if err != nil || !hmac.Equal(mac, expected) {
		return relayGrantInventoryCursor{}, errRelayHostObservationDenied
	}
	atMS, expiresMS := int64(binary.BigEndian.Uint64(body[:8])), int64(binary.BigEndian.Uint64(body[8:16]))
	profileEnd := 17 + int(body[16])
	if atMS <= 0 || atMS > nowMS || nowMS >= expiresMS || expiresMS > relayHostSafeInteger ||
		expiresMS-atMS > relayGrantInventoryCursorTTL.Milliseconds() || profileEnd <= 17 || profileEnd >= len(body) {
		return relayGrantInventoryCursor{}, errRelayHostObservationDenied
	}
	return relayGrantInventoryCursor{atMS: atMS, expiresMS: expiresMS,
		after: relaypolicy.GrantInventoryKey{ProfileID: string(body[17:profileEnd]), GrantID: string(body[profileEnd:])}}, nil
}

// The caller authenticates the exact installed host peer before providing the
// transport callback. Resolve the current host again under the effect fence.
// The callback may frame a reply but must not write it while the fence is held.
func collectRelayGrantInventory(ctx context.Context, gate *relayAuthorityGate, continuation string,
	send func(context.Context, verifiedRelayHostObservation, relayGrantInventoryPage) error) error {
	return collectRelayGrantInventoryForAudience(ctx, gate, continuation, nil, send)
}

func collectRelayGrantInventoryForAudience(ctx context.Context, gate *relayAuthorityGate, continuation string,
	authorize func(context.Context, *sql.Tx) (string, error),
	send func(context.Context, verifiedRelayHostObservation, relayGrantInventoryPage) error) error {
	if gate == nil || gate.runtime == nil || send == nil || len(continuation) > relayGrantInventoryCursorLimit {
		return errRelayHostObservationDenied
	}
	fence := gate.runtime.store.relayEffectFence()
	if !fence.TryLock() {
		return errRelayHostObservationDenied
	}
	held, observation, release, err := gate.holdCurrentFenced(ctx, fence.Unlock)
	if err != nil {
		return err
	}
	defer release()
	nowMS := gate.clock().UnixMilli()
	if nowMS <= 0 || nowMS > relayHostSafeInteger-relayGrantInventoryCursorTTL.Milliseconds() {
		return errRelayHostObservationDenied
	}
	cursor := relayGrantInventoryCursor{atMS: nowMS, expiresMS: nowMS + relayGrantInventoryCursorTTL.Milliseconds()}
	var audience string
	var entries []relaypolicy.GrantInventoryEntry
	var firstExpiry int64
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		var err error
		if authorize != nil {
			audience, err = authorize(ctx, tx)
			if err != nil {
				return err
			}
			if audience == "" {
				return errRelayHostObservationDenied
			}
		}
		if continuation != "" {
			cursor, err = gate.openGrantInventoryCursor(continuation, observation.head, audience, nowMS)
			if err != nil {
				return err
			}
		}
		entries, firstExpiry, err = relaypolicy.ReadGrantInventory(ctx, tx, cursor.atMS, cursor.after, relayGrantInventoryPageSize+1)
		return err
	})
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.ExpiresMS > relayHostSafeInteger {
			return errRelayHostObservationDenied
		}
	}
	if firstExpiry != 0 {
		cursor.expiresMS = min(cursor.expiresMS, firstExpiry)
	}
	if finishedMS := gate.clock().UnixMilli(); finishedMS < nowMS || finishedMS >= cursor.expiresMS || held.Err() != nil {
		return errRelayHostObservationDenied
	}
	page := relayGrantInventoryPage{Version: 1, ObservedAtMS: cursor.atMS, Entries: entries}
	if len(entries) > relayGrantInventoryPageSize {
		page.Entries = entries[:relayGrantInventoryPageSize]
		cursor.after = page.Entries[len(page.Entries)-1].GrantInventoryKey
		page.Next, err = gate.grantInventoryCursor(observation.head, audience, cursor)
		if err != nil {
			return err
		}
	}
	return send(held, observation, page)
}
