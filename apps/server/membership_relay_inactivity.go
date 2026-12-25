package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayInactivityCoverageTable = "relay_inactivity_coverage"
const relayInactiveRevocationTable = "relay_inactivity_revocations"

type relayGrantInactivityPolicy struct {
	idle  time.Duration
	drain time.Duration
}

func (policy relayGrantInactivityPolicy) idleAge() time.Duration {
	idle := policy.idle
	if idle == 0 {
		idle = relaypolicy.DefaultGrantInactivity
	}
	return idle
}

func (policy relayGrantInactivityPolicy) retirementAge() time.Duration {
	idle := policy.idleAge()
	if idle < time.Millisecond || policy.drain < time.Millisecond || idle+policy.drain < idle {
		return 0
	}
	return idle + policy.drain
}

type relayGrantInactivity struct {
	policy   relayGrantInactivityPolicy
	coverage relayInactivityCoverage
}

type relayInactivityCoverage struct {
	runtime string
	sinceMS int64
	atMS    int64
	clean   bool
}

func readRelayInactivityCoverage(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope) (relayInactivityCoverage, error) {
	var coverage relayInactivityCoverage
	present, err := relayResetTableExists(ctx, tx, relayInactivityCoverageTable)
	if err != nil || !present {
		return coverage, err
	}
	err = tx.QueryRowContext(ctx, `SELECT runtime_id,since_ms,at_ms,clean FROM main.relay_inactivity_coverage
		WHERE relay_id=? AND generation_id=?`, scope.RelayID, scope.GenerationID).
		Scan(&coverage.runtime, &coverage.sinceMS, &coverage.atMS, &coverage.clean)
	if errors.Is(err, sql.ErrNoRows) {
		return coverage, nil
	}
	if err != nil || !validHexID(coverage.runtime, 32) || coverage.sinceMS <= 0 ||
		coverage.sinceMS > coverage.atMS || coverage.atMS > relayHostSafeInteger {
		return relayInactivityCoverage{}, errRelayHostObservationDenied
	}
	return coverage, nil
}

func ensureRelayInactivityTables(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS main.relay_inactivity_coverage (
		relay_id TEXT NOT NULL, generation_id TEXT NOT NULL, runtime_id TEXT NOT NULL,
		since_ms INTEGER NOT NULL CHECK(since_ms>0), at_ms INTEGER NOT NULL CHECK(at_ms>=since_ms),
		clean INTEGER NOT NULL CHECK(clean IN (0,1)), PRIMARY KEY(relay_id,generation_id)
	) STRICT, WITHOUT ROWID`); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS main.relay_inactivity_revocations (
		relay_id TEXT NOT NULL, generation_id TEXT NOT NULL, grant_id TEXT NOT NULL REFERENCES relay_admission_grants(grant_id),
		retired_ms INTEGER NOT NULL CHECK(retired_ms>0), PRIMARY KEY(relay_id,generation_id,grant_id)
	) STRICT, WITHOUT ROWID`)
	return err
}

func writeRelayInactivityCoverage(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, coverage relayInactivityCoverage) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO main.relay_inactivity_coverage(relay_id,generation_id,runtime_id,since_ms,at_ms,clean)
		VALUES (?,?,?,?,?,?) ON CONFLICT(relay_id,generation_id) DO UPDATE SET
		runtime_id=excluded.runtime_id,since_ms=excluded.since_ms,at_ms=excluded.at_ms,clean=excluded.clean`,
		scope.RelayID, scope.GenerationID, coverage.runtime, coverage.sinceMS, coverage.atMS, coverage.clean)
	return err
}

var errRelayInactivityUnchanged = errors.New("Relay inactivity authority did not change")

// The installed capacity owner must not advance F while preparing an OPEN
// whose Host command is bound to the previously observed F head. The closed
// bootstrap established this marker before the first policy was issued.
func (gate *relayAuthorityGate) reuseOpenGrantInactivity(ctx context.Context,
	policy *relayGrantInactivityPolicy) (bool, error) {
	if gate == nil || gate.runtime == nil || policy == nil || policy.retirementAge() == 0 ||
		gate.grantActivity == nil || !validHexID(gate.runtime.id, 32) {
		return false, errRelayHostObservationDenied
	}
	var coverage relayInactivityCoverage
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		coverage, err = readRelayInactivityCoverage(ctx, tx, gate.authority.scope)
		return err
	}); err != nil {
		return false, err
	}
	if coverage.runtime != gate.runtime.id {
		return false, nil
	}
	if coverage.clean {
		return false, errRelayHostObservationDenied
	}
	gate.grantInactivity = &relayGrantInactivity{policy: *policy, coverage: coverage}
	return true, nil
}

// An open marker is durable before accepting sessions. A crash, uncertain
// Host transition or launch without tracking cannot certify legacy silence.
func (gate *relayAuthorityGate) openGrantInactivity(ctx context.Context, policy *relayGrantInactivityPolicy) error {
	return gate.openGrantInactivityExact(ctx, policy, "", nil, nil)
}

// openGrantInactivityExact is used only after an independent Host permit has
// pinned the predecessor and operation. The caller's verifier runs inside the
// F writer transaction, so S/C and broker state cannot change underneath it.
func (gate *relayAuthorityGate) openGrantInactivityExact(ctx context.Context,
	policy *relayGrantInactivityPolicy, exactOperation string,
	expectedF *relayHostAuthorityHead, verify relayAuthorityMutation) error {
	if policy == nil {
		present, err := relayTablePresent(ctx, gate.authority.db, relayInactivityCoverageTable)
		if err != nil || !present {
			return err
		}
	}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	now := gate.clock().UnixMilli()
	scope := gate.authority.scope
	operation := exactOperation
	if operation == "" {
		var err error
		operation, err = randomHex(32)
		if err != nil {
			return err
		}
	} else if !validHexID(operation, 64) || expectedF == nil || !expectedF.valid() ||
		policy == nil || verify == nil || operation == expectedF.Operation {
		return errRelayHostObservationDenied
	}
	if expectedF != nil && observation.head != *expectedF {
		return errRelayHostObservationDenied
	}
	// An exact restart permit pins both the predecessor and the operation.
	// Keep the room fence while finalizing that same committed transition with
	// fresh Host proof if the initial observation expires after SQLite commit.
	// Ordinary inactivity changes retain the original observation deadline.
	var settlement context.Context
	if exactOperation != "" {
		var cancel context.CancelFunc
		settlement, cancel = context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
	}
	var next relayInactivityCoverage
	_, err = gate.changeObservedWithSettlement(held, settlement, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if verify != nil {
			if err := verify(ctx, tx); err != nil {
				return err
			}
		}
		previous, err := readRelayInactivityCoverage(ctx, tx, scope)
		if err != nil {
			return err
		}
		if policy == nil && previous.runtime == "" {
			return errRelayInactivityUnchanged
		}
		if err := verifyRelayWriteBoundary(ctx, tx, []string{relayInactivityCoverageTable, relayInactiveRevocationTable,
			"relay_server_authority"}, true); err != nil {
			return err
		}
		if policy == nil {
			if err := verifyRelayWriteBoundary(ctx, tx, []string{relayInactivityCoverageTable}, false); err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `DELETE FROM main.relay_inactivity_coverage WHERE relay_id=? AND generation_id=?`,
				scope.RelayID, scope.GenerationID)
			return err
		}
		if gate.grantActivity == nil || policy.retirementAge() == 0 || !validHexID(gate.runtime.id, 32) ||
			now <= 0 || now > relayHostSafeInteger || now < previous.atMS {
			return errRelayHostObservationDenied
		}
		if err := ensureRelayInactivityTables(ctx, tx); err != nil {
			return err
		}
		next = relayInactivityCoverage{runtime: gate.runtime.id, sinceMS: now, atMS: now}
		if previous.clean && previous.runtime != next.runtime {
			next.sinceMS = previous.sinceMS
		}
		return writeRelayInactivityCoverage(ctx, tx, scope, next)
	}, nil)
	if errors.Is(err, errRelayInactivityUnchanged) && !gate.runtime.authorityUncertain {
		return nil
	}
	if err == nil && policy != nil {
		gate.grantInactivity = &relayGrantInactivity{policy: *policy, coverage: next}
	}
	return err
}

func relayTablePresent(ctx context.Context, db *sql.DB, table string) (bool, error) {
	var present bool
	err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name=? COLLATE NOCASE)`, table).Scan(&present)
	return present, err
}

func (gate *relayAuthorityGate) completeGrantActivity(nowMS int64) bool {
	buffer := gate.grantActivity
	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	if nowMS < gate.grantInactivity.coverage.atMS {
		buffer.incomplete = true
	}
	return len(buffer.pending) == 0 && !buffer.incomplete
}

// A covered idle basis can finish existing work during the drain tail.
// Evaluate the fence in the same writer snapshot as fresh allocations. An
// authenticated observation pending a Host flush is already sufficient to
// keep that exact live basis open, but cannot reopen a retired grant.
func (gate *relayAuthorityGate) checkNewGrantWork(ctx context.Context, tx *sql.Tx, now time.Time) relaypolicy.CheckNewGrantWork {
	inactivity := gate.grantInactivity
	if inactivity == nil {
		return nil
	}
	cutoff := now.Add(-inactivity.policy.idleAge()).UnixMilli()
	since := inactivity.coverage.sinceMS
	if cutoff < since || now.UnixMilli() < inactivity.coverage.atMS {
		return nil
	}
	return func(first, second string) error {
		buffer := gate.grantActivity
		buffer.mu.Lock()
		if buffer.incomplete {
			buffer.mu.Unlock()
			return nil
		}
		buffer.mu.Unlock()
		for index, grant := range [...]string{first, second} {
			if index == 1 && grant == first {
				break
			}
			lineage, err := relaypolicy.ReadGrantLineageActivity(ctx, tx, gate.authority.scope, now.UnixMilli(), grant)
			if err != nil {
				return err
			}
			buffer.mu.Lock()
			draining := false
			if !buffer.incomplete {
				for _, basis := range lineage {
					pending := buffer.pending[relayGrantActivityKey{basis.ProfileID, basis.GrantID}].LatestMS()
					if max(since, basis.IssuedMS, basis.LatestMS, pending) <= cutoff {
						draining = true
						break
					}
				}
			}
			buffer.mu.Unlock()
			if draining {
				return errRelayIngressPaused
			}
		}
		return nil
	}
}

// A managed DRAIN keeps the same Server runtime eligible for a later OPEN.
// Flush every observation before discarding the old owner, but leave the
// durable marker dirty so a crash cannot be mistaken for a clean shutdown.
func (gate *relayAuthorityGate) pauseGrantInactivity(ctx context.Context) error {
	if gate.grantInactivity == nil {
		return nil
	}
	for range (gate.grantActivity.limit + relayMaintenanceBatch - 1) / relayMaintenanceBatch {
		if err := gate.flushGrantActivity(ctx); err != nil {
			return err
		}
		gate.grantActivity.mu.Lock()
		complete := len(gate.grantActivity.pending) == 0
		gate.grantActivity.mu.Unlock()
		if complete {
			break
		}
	}
	if !gate.completeGrantActivity(gate.clock().UnixMilli()) {
		return errRelayHostObservationDenied
	}
	return nil
}

// No process can report a clean exit with observations still in RAM. The
// session fence stays held from the final emptiness check through stop.
func (gate *relayAuthorityGate) closeGrantInactivity(ctx context.Context) error {
	if gate.grantInactivity == nil {
		return nil
	}
	if err := gate.pauseGrantInactivity(ctx); err != nil {
		return err
	}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	now := gate.clock().UnixMilli()
	if !gate.completeGrantActivity(now) {
		return errRelayHostObservationDenied
	}
	operation, err := randomHex(32)
	if err != nil {
		return err
	}
	current := gate.grantInactivity.coverage
	next := current
	next.atMS, next.clean = now, true
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := verifyRelayWriteBoundary(ctx, tx, []string{relayInactivityCoverageTable, "relay_server_authority"}, true); err != nil {
			return err
		}
		stored, err := readRelayInactivityCoverage(ctx, tx, gate.authority.scope)
		if err != nil || stored != current {
			return errRelayHostObservationDenied
		}
		return writeRelayInactivityCoverage(ctx, tx, gate.authority.scope, next)
	})
	if err == nil {
		gate.runtime.stopFenced()
	}
	return err
}

// The configured drain tail preserves already accepted work without giving
// its arrival any influence over the deadline. The hard grant expiry still
// applies. No envelope is acknowledged or removed by retiring a grant.
func (gate *relayAuthorityGate) retireInactiveGrants(ctx context.Context) error {
	inactivity := gate.grantInactivity
	if inactivity == nil {
		return nil
	}
	since := time.UnixMilli(inactivity.coverage.sinceMS)
	if gate.clock().Before(since.Add(inactivity.policy.retirementAge())) {
		return nil
	}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	now := gate.clock()
	if !gate.completeGrantActivity(now.UnixMilli()) || now.Before(since.Add(inactivity.policy.retirementAge())) {
		return nil
	}
	scope := gate.authority.scope
	var candidates []relaypolicy.InactiveGrantCandidate
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		stored, err := readRelayInactivityCoverage(ctx, tx, scope)
		if err != nil || stored != inactivity.coverage {
			return errRelayHostObservationDenied
		}
		candidates, err = relaypolicy.ReadInactiveGrantCandidates(ctx, tx, scope, now, since,
			inactivity.policy.retirementAge(), relayMaintenanceBatch)
		return err
	})
	if err != nil || len(candidates) == 0 {
		return err
	}
	operation, err := randomHex(32)
	if err != nil {
		return err
	}
	var retired []string
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := verifyRelayWriteBoundary(ctx, tx, []string{"relay_admission_grants", relayInactiveRevocationTable,
			"relay_server_authority"}, true); err != nil {
			return err
		}
		if !gate.completeGrantActivity(now.UnixMilli()) {
			return errRelayHostObservationDenied
		}
		retired = retired[:0]
		for _, candidate := range candidates {
			expires, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), candidate.ProfileID, candidate.GrantID)
			if errors.Is(err, relaypolicy.ErrGrantNotFound) {
				continue // A previous candidate can retire this exact descendant.
			}
			if err != nil || expires != candidate.ExpiresMS {
				return errRelayHostObservationDenied
			}
			ids, err := relaypolicy.RevokeGrantLineage(ctx, tx, now, candidate.GrantID)
			if err != nil {
				return err
			}
			if len(ids) != 0 {
				_, err = tx.ExecContext(ctx, `INSERT INTO main.relay_inactivity_revocations
					(relay_id,generation_id,grant_id,retired_ms) VALUES(?,?,?,?)`, scope.RelayID,
					scope.GenerationID, candidate.GrantID, now.UnixMilli())
				if err != nil {
					return fmt.Errorf("record Relay inactivity retirement: %w", err)
				}
				retired = append(retired, ids...)
			}
		}
		if len(retired) == 0 {
			return errRelayInactivityUnchanged
		}
		return nil
	})
	if errors.Is(err, errRelayInactivityUnchanged) && !gate.runtime.authorityUncertain {
		return nil
	}
	if err != nil {
		return err
	}
	gate.runtime.retireRelayGrantSessions("", retired)
	gate.recordOperation(relayOperationGrantRevoked, int64(len(retired)))
	return nil
}
