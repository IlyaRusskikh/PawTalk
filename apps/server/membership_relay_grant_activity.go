package main

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayGrantActivityKey struct{ profile, grant string }

type relayPendingGrantActivity struct {
	relayGrantActivityKey
	relaypolicy.GrantActivity
}

type relayGrantActivityBuffer struct {
	mu         sync.Mutex
	limit      int
	pending    map[relayGrantActivityKey]relaypolicy.GrantActivity
	order      []relayGrantActivityKey
	incomplete bool
}

// Capture the exact observations already accepted before an authority
// mutation. The room effect fence serializes protected operations; the buffer
// lock also protects a concurrent observation that arrives at its boundary.
func (buffer *relayGrantActivityBuffer) prefix() []relayPendingGrantActivity {
	if buffer == nil {
		return nil
	}
	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	batch := make([]relayPendingGrantActivity, 0, len(buffer.order))
	for _, key := range buffer.order {
		batch = append(batch, relayPendingGrantActivity{key, buffer.pending[key]})
	}
	return batch
}

// Remove only the values committed by the exact completed Host transition.
// Later observations of the same grant stay pending for a subsequent writer.
func (buffer *relayGrantActivityBuffer) committedPrefix(batch []relayPendingGrantActivity) {
	if buffer == nil || len(batch) == 0 {
		return
	}
	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	for _, entry := range batch {
		if buffer.pending[entry.relayGrantActivityKey] == entry.GrantActivity {
			delete(buffer.pending, entry.relayGrantActivityKey)
		}
	}
	retained := buffer.order[:0]
	for _, key := range buffer.order {
		if _, present := buffer.pending[key]; present {
			retained = append(retained, key)
		}
	}
	clear(buffer.order[len(retained):])
	buffer.order = retained
}

func (gate *relayAuthorityGate) ensureGrantActivitySchema(ctx context.Context) error {
	return gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := relaypolicy.EnsureGrantActivitySchema(ctx, tx); err != nil {
			return err
		}
		return verifyRelayWriteBoundary(ctx, tx, []string{relaypolicy.GrantActivityTable}, true)
	})
}

func (gate *relayAuthorityGate) recordGrantActivity(profile, grant string, value relaypolicy.GrantActivity) {
	if gate == nil || gate.grantActivity == nil || profile == "" || grant == "" || value.LatestMS() <= 0 {
		return
	}
	buffer, key := gate.grantActivity, relayGrantActivityKey{profile, grant}
	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	last, exists := buffer.pending[key]
	if !exists {
		if len(buffer.pending) >= buffer.limit {
			buffer.incomplete = true
			return
		}
		buffer.order = append(buffer.order, key)
	}
	buffer.pending[key] = relaypolicy.GrantActivity{
		ConnectedMS: max(last.ConnectedMS, value.ConnectedMS), SentMS: max(last.SentMS, value.SentMS),
		ReceivedMS: max(last.ReceivedMS, value.ReceivedMS),
	}
}

var errRelayGrantActivityUnchanged = errors.New("Relay grant observations did not change")

// flushGrantActivity is the only durable write path. Both Host transition
// phases replay the same immutable prefix and the same check time. If either
// phase fails, the pending prefix remains available for a later verified run.
func (gate *relayAuthorityGate) flushGrantActivity(ctx context.Context) error {
	buffer := gate.grantActivity
	buffer.mu.Lock()
	empty := len(buffer.order) == 0
	buffer.mu.Unlock()
	if empty {
		return nil
	}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	now := gate.clock()
	buffer.mu.Lock()
	batch := make([]relayPendingGrantActivity, 0, min(len(buffer.order), relayMaintenanceBatch))
	for _, key := range buffer.order[:cap(batch)] {
		value := buffer.pending[key]
		if value.LatestMS() > now.UnixMilli() {
			buffer.incomplete = true
			buffer.mu.Unlock()
			return errRelayHostObservationDenied
		}
		batch = append(batch, relayPendingGrantActivity{key, value})
	}
	buffer.mu.Unlock()
	if len(batch) == 0 {
		return nil
	}
	operation, err := randomHex(32)
	if err != nil {
		return err
	}
	_, err = gate.changeObservedWithSettlementMode(held, held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := verifyRelayWriteBoundary(ctx, tx, []string{relaypolicy.GrantActivityTable}, true); err != nil {
			return err
		}
		changed := false
		for _, entry := range batch {
			advanced, err := relaypolicy.StoreGrantActivity(ctx, tx, gate.authority.scope, now, entry.profile, entry.grant, entry.GrantActivity)
			if err != nil {
				return err
			}
			changed = changed || advanced
		}
		if !changed {
			return errRelayGrantActivityUnchanged
		}
		return nil
	}, nil, false)
	if err != nil && !errors.Is(err, errRelayGrantActivityUnchanged) {
		return err
	}
	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	clear(buffer.order[:len(batch)])
	buffer.order = buffer.order[len(batch):]
	for _, entry := range batch {
		if buffer.pending[entry.relayGrantActivityKey] == entry.GrantActivity {
			delete(buffer.pending, entry.relayGrantActivityKey)
		} else {
			buffer.order = append(buffer.order, entry.relayGrantActivityKey)
		}
	}
	if len(buffer.order) == 0 {
		buffer.order = nil
	}
	return nil
}

func (gate *relayAuthorityGate) readInactiveGrantCandidates(ctx context.Context, coverageSince time.Time,
	idle time.Duration) ([]relaypolicy.InactiveGrantCandidate, error) {
	if gate == nil || gate.grantActivity == nil {
		return nil, errRelayHostObservationDenied
	}
	var candidates []relaypolicy.InactiveGrantCandidate
	err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		gate.grantActivity.mu.Lock()
		complete := len(gate.grantActivity.pending) == 0 && !gate.grantActivity.incomplete
		gate.grantActivity.mu.Unlock()
		if !complete {
			return errRelayHostObservationDenied
		}
		var err error
		candidates, err = relaypolicy.ReadInactiveGrantCandidates(ctx, tx, gate.authority.scope, gate.clock(), coverageSince,
			idle, relayMaintenanceBatch)
		return err
	})
	if err != nil {
		return nil, err
	}
	return candidates, nil
}
