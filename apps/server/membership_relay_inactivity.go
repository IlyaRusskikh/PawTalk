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

func (policy relayGrantInactivityPolicy) retirementAge() time.Duration {
	idle := policy.idle
	if idle == 0 {
		idle = relaypolicy.DefaultGrantInactivity
	}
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

// An open marker is durable before accepting sessions. A crash, uncertain
// Host transition or launch without tracking cannot certify legacy silence.
func (gate *relayAuthorityGate) openGrantInactivity(ctx context.Context, policy *relayGrantInactivityPolicy) error {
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
	operation, err := randomHex(32)
	if err != nil {
		return err
	}
	var next relayInactivityCoverage
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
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
	})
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

// No process can report a clean exit with observations still in RAM. The
// session fence stays held from the final emptiness check through stop.
func (gate *relayAuthorityGate) closeGrantInactivity(ctx context.Context) error {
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
