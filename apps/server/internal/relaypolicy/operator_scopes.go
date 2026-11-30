package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
)

const RelayOperatorTable = "relay_operator_scopes"

const maxRelayOperatorRevision int64 = 1<<53 - 1

var (
	ErrRelayOperatorInvalid = errors.New("invalid Relay operator binding or scopes")
	ErrRelayOperatorChanged = errors.New("Relay operator assignment revision changed")
	ErrRelayOperatorRetired = errors.New("Relay operator binding retired")
)

type RelayOperatorScopes uint8

const (
	RelayOperatorView RelayOperatorScopes = 1 << iota
	RelayOperatorUsersView
	RelayOperatorUsersManage
	RelayOperatorInvitesManage
	RelayOperatorPolicyManage
	RelayOperatorAuditView
	allRelayOperatorScopes RelayOperatorScopes = 1<<iota - 1
)

func (scopes RelayOperatorScopes) Has(required RelayOperatorScopes) bool {
	return required != 0 && scopes.valid() && required.valid() && scopes&required == required
}

func (scopes RelayOperatorScopes) valid() bool {
	return scopes & ^allRelayOperatorScopes == 0
}

// RelayOperatorBinding is resolved by the caller from the current protected
// Community device and exact Host authority. The ledger grants no Community
// role, Relay admission, or authority to manage the host.
type RelayOperatorBinding struct {
	Room                                  FriendCodeScope
	CutoverDigest                         string
	OriginalProfileID, EffectiveProfileID string
	DeviceID                              string
}

func (binding RelayOperatorBinding) valid() bool {
	return validRelayOperatorRoom(binding.Room, binding.CutoverDigest) && validFriendRequestDeviceID(binding.OriginalProfileID) &&
		validFriendRequestDeviceID(binding.EffectiveProfileID) && validFriendRequestDeviceID(binding.DeviceID)
}

func validRelayOperatorRoom(room FriendCodeScope, cutover string) bool {
	return validFriendRequestDeviceID(room.RelayID) && validFriendRequestDeviceID(room.GenerationID) && validFriendRequestDeviceID(cutover)
}

type RelayOperatorAssignment struct {
	Revision int64
	Scopes   RelayOperatorScopes
	Retired  bool
}

func EnsureRelayOperatorSchema(ctx context.Context, tx *sql.Tx) error {
	if tx == nil {
		return ErrRelayOperatorInvalid
	}
	_, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS main.relay_operator_scopes (
		relay_id TEXT NOT NULL CHECK(length(relay_id)=64 AND relay_id NOT GLOB '*[^0-9a-f]*'),
		generation_id TEXT NOT NULL CHECK(length(generation_id)=64 AND generation_id NOT GLOB '*[^0-9a-f]*'),
		cutover_digest TEXT NOT NULL CHECK(length(cutover_digest)=64 AND cutover_digest NOT GLOB '*[^0-9a-f]*'),
		original_profile_id TEXT NOT NULL CHECK(length(original_profile_id)=64 AND original_profile_id NOT GLOB '*[^0-9a-f]*'),
		effective_profile_id TEXT NOT NULL CHECK(length(effective_profile_id)=64 AND effective_profile_id NOT GLOB '*[^0-9a-f]*'),
		device_id TEXT NOT NULL CHECK(length(device_id)=64 AND device_id NOT GLOB '*[^0-9a-f]*'),
		revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
		scopes INTEGER NOT NULL CHECK(scopes BETWEEN 0 AND 63),
		retired INTEGER NOT NULL CHECK(retired IN (0,1) AND (retired=0 OR scopes=0)),
		PRIMARY KEY(relay_id,generation_id,cutover_digest,original_profile_id,effective_profile_id,device_id)
	) STRICT, WITHOUT ROWID`)
	return err
}

func relayOperatorTableExists(ctx context.Context, tx *sql.Tx) (bool, error) {
	var present bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name=? AND type='table')`,
		RelayOperatorTable).Scan(&present)
	return present, err
}

// ReadRelayOperator denies authority on legacy schemas without creating a table.
// An assignment is usable only together with the caller's live state checks.
func ReadRelayOperator(ctx context.Context, tx *sql.Tx, binding RelayOperatorBinding) (RelayOperatorAssignment, error) {
	if tx == nil || !binding.valid() {
		return RelayOperatorAssignment{}, ErrRelayOperatorInvalid
	}
	present, err := relayOperatorTableExists(ctx, tx)
	if err != nil || !present {
		return RelayOperatorAssignment{}, err
	}
	return readRelayOperator(ctx, tx, binding)
}

func readRelayOperator(ctx context.Context, tx *sql.Tx, binding RelayOperatorBinding) (RelayOperatorAssignment, error) {
	var assignment RelayOperatorAssignment
	err := tx.QueryRowContext(ctx, `SELECT revision,scopes,retired FROM main.relay_operator_scopes
		WHERE relay_id=? AND generation_id=? AND cutover_digest=? AND original_profile_id=? AND effective_profile_id=? AND device_id=?`,
		binding.Room.RelayID, binding.Room.GenerationID, binding.CutoverDigest,
		binding.OriginalProfileID, binding.EffectiveProfileID, binding.DeviceID).Scan(&assignment.Revision, &assignment.Scopes, &assignment.Retired)
	if errors.Is(err, sql.ErrNoRows) {
		return RelayOperatorAssignment{}, nil
	}
	if err != nil {
		return RelayOperatorAssignment{}, err
	}
	if assignment.Revision <= 0 || assignment.Revision > maxRelayOperatorRevision || !assignment.Scopes.valid() ||
		(assignment.Retired && assignment.Scopes != 0) {
		return RelayOperatorAssignment{}, ErrRelayOperatorInvalid
	}
	return assignment, nil
}

// SetRelayOperatorScopes compares the exact binding revision on the caller's
// protected writer. A zero mask revokes the assignment while retaining its CAS
// revision. An identity retired by its lifecycle can never be reassigned.
func SetRelayOperatorScopes(ctx context.Context, tx *sql.Tx, binding RelayOperatorBinding,
	expectedRevision int64, scopes RelayOperatorScopes) (RelayOperatorAssignment, bool, error) {
	if tx == nil || !binding.valid() || !scopes.valid() || expectedRevision < 0 || expectedRevision > maxRelayOperatorRevision {
		return RelayOperatorAssignment{}, false, ErrRelayOperatorInvalid
	}
	current, err := readRelayOperator(ctx, tx, binding)
	if err != nil {
		return RelayOperatorAssignment{}, false, err
	}
	if current.Revision != expectedRevision {
		return RelayOperatorAssignment{}, false, ErrRelayOperatorChanged
	}
	if current.Retired {
		return RelayOperatorAssignment{}, false, ErrRelayOperatorRetired
	}
	if current.Scopes == scopes {
		return current, false, nil
	}
	if expectedRevision == maxRelayOperatorRevision {
		return RelayOperatorAssignment{}, false, ErrRelayOperatorInvalid
	}
	next := RelayOperatorAssignment{Revision: expectedRevision + 1, Scopes: scopes}
	result, err := tx.ExecContext(ctx, `INSERT INTO main.relay_operator_scopes
		(relay_id,generation_id,cutover_digest,original_profile_id,effective_profile_id,device_id,revision,scopes,retired)
		VALUES(?,?,?,?,?,?,?,?,0)
		ON CONFLICT(relay_id,generation_id,cutover_digest,original_profile_id,effective_profile_id,device_id) DO UPDATE
		SET revision=excluded.revision, scopes=excluded.scopes WHERE revision=? AND retired=0`,
		binding.Room.RelayID, binding.Room.GenerationID, binding.CutoverDigest,
		binding.OriginalProfileID, binding.EffectiveProfileID, binding.DeviceID, next.Revision, next.Scopes, expectedRevision)
	if err != nil {
		return RelayOperatorAssignment{}, false, err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return RelayOperatorAssignment{}, false, err
	}
	if changed != 1 {
		return RelayOperatorAssignment{}, false, ErrRelayOperatorChanged
	}
	return next, true, nil
}

type RelayOperatorRetirement struct {
	ProfileID string
	DeviceID  string
}

// RetireRelayOperators removes authority in the same writer transaction as the
// protected Community lifecycle change. A supplied profile matches either side
// of the binding. Supplying a device restricts the selection to that device.
func RetireRelayOperators(ctx context.Context, tx *sql.Tx, room FriendCodeScope,
	cutover string, target RelayOperatorRetirement) (int64, error) {
	if tx == nil || !validRelayOperatorRoom(room, cutover) || (target.ProfileID == "" && target.DeviceID == "") ||
		(target.ProfileID != "" && !validFriendRequestDeviceID(target.ProfileID)) ||
		(target.DeviceID != "" && !validFriendRequestDeviceID(target.DeviceID)) {
		return 0, ErrRelayOperatorInvalid
	}
	present, err := relayOperatorTableExists(ctx, tx)
	if err != nil || !present {
		return 0, err
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.relay_operator_scopes SET revision=revision+1,scopes=0,retired=1
		WHERE relay_id=:relay_id AND generation_id=:generation_id AND cutover_digest=:cutover AND retired=0
		AND (:profile='' OR original_profile_id=:profile OR effective_profile_id=:profile)
		AND (:device='' OR device_id=:device)`, sql.Named("relay_id", room.RelayID), sql.Named("generation_id", room.GenerationID),
		sql.Named("cutover", cutover), sql.Named("profile", target.ProfileID), sql.Named("device", target.DeviceID))
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}
