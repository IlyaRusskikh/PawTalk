package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
	"math"
)

const FirstContactBrokerBudgetTable = "relay_first_contact_broker_budget"

// FirstContactBrokerBudget is the existing queue policy pinned to a private
// broker generation. A resolution shares the live request quota and adds at
// most one permanent key per original request.
type FirstContactBrokerBudget struct {
	MaxEnvelopeBytes        int64
	MaxReservedBytes        int64
	MaxReservations         int64
	MaxRetainedReservations int64
	Resolutions             bool
}

func (budget FirstContactBrokerBudget) valid() bool {
	return budget.MaxEnvelopeBytes > 0 && budget.MaxReservedBytes >= budget.MaxEnvelopeBytes &&
		budget.MaxReservations > 0 && budget.MaxRetainedReservations >= 0
}

func (budget FirstContactBrokerBudget) retainedLimit() int64 {
	// Legacy requests use MaxReservations even if an addressed request has a
	// different limit. Every insertion therefore leaves at most this many.
	return max(budget.MaxReservations, budget.MaxRetainedReservations)
}

// Capacity budgets all permanent keys and the overhead of every active
// payload, including space for markers while those payloads are being retired.
func (budget FirstContactBrokerBudget) Capacity(payloadOverhead, markerBytes int64) (records, bytes int64, err error) {
	if !budget.valid() || payloadOverhead <= 0 || markerBytes <= 0 {
		return 0, 0, ErrFriendRequestJournal
	}
	records = budget.retainedLimit()
	if budget.Resolutions {
		if records > math.MaxInt64/2 {
			return 0, 0, ErrFriendRequestJournal
		}
		records *= 2
	}
	if budget.MaxReservations > (math.MaxInt64-budget.MaxReservedBytes)/payloadOverhead {
		return 0, 0, ErrFriendRequestJournal
	}
	activeBytes := budget.MaxReservedBytes + budget.MaxReservations*payloadOverhead
	if records > (math.MaxInt64-activeBytes)/markerBytes {
		return 0, 0, ErrFriendRequestJournal
	}
	return records, activeBytes + records*markerBytes, nil
}

// InspectFirstContactBrokerBudget reports whether the exact policy is pinned.
// A generation with requests from another broker cannot be provisioned as new.
func InspectFirstContactBrokerBudget(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, budget FirstContactBrokerBudget) (bool, error) {
	if tx == nil || !scope.valid() || !budget.valid() {
		return false, ErrFriendRequestJournal
	}
	var stored FirstContactBrokerBudget
	err := tx.QueryRowContext(ctx, `
		SELECT max_envelope_bytes,max_reserved_bytes,max_reservations,max_retained_reservations,resolutions
		  FROM main.relay_first_contact_broker_budget WHERE relay_id=? AND generation_id=?`,
		scope.RelayID, scope.GenerationID).Scan(&stored.MaxEnvelopeBytes, &stored.MaxReservedBytes, &stored.MaxReservations,
		&stored.MaxRetainedReservations, &stored.Resolutions)
	found := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if found && stored != budget {
		return false, ErrFriendRequestJournal
	}
	queue, err := friendRequestActiveQueueCTE(ctx, tx)
	if err != nil {
		return false, err
	}
	var retained, active, activeBytes, resolutions int64
	var orphanResolution bool
	err = tx.QueryRowContext(ctx, queue+`
		SELECT (SELECT COUNT(*) FROM retained), (SELECT COUNT(*) FROM active),
		       (SELECT COALESCE(SUM(ciphertext_bytes),0) FROM active),
		       (SELECT COUNT(*) FROM main.relay_friend_resolutions WHERE relay_id=:relay AND generation_id=:generation),
		       EXISTS(SELECT 1 FROM main.relay_friend_resolutions AS f
		               LEFT JOIN retained AS r USING (relay_id,generation_id,requester_id,request_id)
		              WHERE f.relay_id=:relay AND f.generation_id=:generation AND r.request_id IS NULL)`,
		sql.Named("relay", scope.RelayID), sql.Named("generation", scope.GenerationID)).
		Scan(&retained, &active, &activeBytes, &resolutions, &orphanResolution)
	if err != nil {
		return false, err
	}
	if (!found && (retained != 0 || resolutions != 0)) || retained > budget.retainedLimit() ||
		orphanResolution || resolutions > retained || (!budget.Resolutions && resolutions != 0) ||
		active > budget.MaxReservations || activeBytes > budget.MaxReservedBytes {
		return false, ErrFriendRequestJournal
	}
	return found, nil
}

// ProvisionFirstContactBrokerBudget is called in the same prepared host
// authority transaction as the device budget, after verifying an empty stream.
func ProvisionFirstContactBrokerBudget(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, budget FirstContactBrokerBudget) error {
	pinned, err := InspectFirstContactBrokerBudget(ctx, tx, scope, budget)
	if err != nil || pinned {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO main.relay_first_contact_broker_budget
			(relay_id,generation_id,max_envelope_bytes,max_reserved_bytes,max_reservations,max_retained_reservations,resolutions)
		VALUES (?,?,?,?,?,?,?)`, scope.RelayID, scope.GenerationID, budget.MaxEnvelopeBytes, budget.MaxReservedBytes,
		budget.MaxReservations, budget.MaxRetainedReservations, budget.Resolutions)
	return err
}
