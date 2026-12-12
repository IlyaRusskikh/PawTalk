// Package relayreauth contains the opt-in EAR-15 operation ledger prototype.
// It is deliberately not installed by the production Relay schema or HTTP API.
package relayreauth

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"

	"pawtalk/server/internal/access"
)

var ErrDenied = errors.New("direct pair reauthorization denied")

// Schema must be installed only by an explicit prototype setup. A production
// migration additionally needs the Host protocol floor and authority projection.
const Schema = `CREATE TABLE main.relay_direct_pair_predecessors (
	relay_id TEXT NOT NULL, generation_id TEXT NOT NULL,
	first_profile TEXT NOT NULL, first_device TEXT NOT NULL,
	second_profile TEXT NOT NULL, second_device TEXT NOT NULL,
	consent_digest TEXT NOT NULL, consent_fence INTEGER NOT NULL CHECK (consent_fence >= 0),
	offer_digest TEXT NOT NULL,
	first_revision INTEGER NOT NULL CHECK (first_revision >= 0),
	second_revision INTEGER NOT NULL CHECK (second_revision >= 0),
	first_grant TEXT NOT NULL, second_grant TEXT NOT NULL,
	first_roster TEXT NOT NULL, second_roster TEXT NOT NULL,
	expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > 0),
	PRIMARY KEY (relay_id,generation_id,first_profile,first_device,second_profile,second_device,consent_digest),
	CHECK (first_profile < second_profile)
) STRICT, WITHOUT ROWID;
CREATE TABLE main.relay_direct_pair_reauthorizations (
	relay_id TEXT NOT NULL, generation_id TEXT NOT NULL, operation_id TEXT NOT NULL,
	first_profile TEXT NOT NULL, first_device TEXT NOT NULL,
	second_profile TEXT NOT NULL, second_device TEXT NOT NULL,
	predecessor_digest TEXT NOT NULL, predecessor_fence INTEGER NOT NULL CHECK (predecessor_fence >= 0),
	first_revision INTEGER NOT NULL CHECK (first_revision >= 0),
	second_revision INTEGER NOT NULL CHECK (second_revision >= 0),
	first_grant TEXT NOT NULL, second_grant TEXT NOT NULL,
	first_roster TEXT NOT NULL, second_roster TEXT NOT NULL,
	scope TEXT NOT NULL, policy_digest TEXT NOT NULL, challenge TEXT NOT NULL,
	terms_digest TEXT NOT NULL, challenge_expires_at_ms INTEGER NOT NULL CHECK (challenge_expires_at_ms > 0),
	lease_expires_at_ms INTEGER NOT NULL CHECK (lease_expires_at_ms > 0),
	confirmations INTEGER NOT NULL CHECK (confirmations BETWEEN 0 AND 3),
	status TEXT NOT NULL CHECK (status IN ('pending','expired','invalidated','committed')),
	committed_digest TEXT NOT NULL,
	PRIMARY KEY (relay_id,generation_id,operation_id),
	CHECK (first_profile < second_profile),
	CHECK ((status = 'committed' AND confirmations = 3 AND length(committed_digest) = 64)
	    OR (status <> 'committed' AND committed_digest = ''))
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX main.relay_direct_pair_reauthorizations_pending
	ON relay_direct_pair_reauthorizations (relay_id,generation_id,first_profile,first_device,second_profile,second_device)
	WHERE status = 'pending';`

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

const maxSafeJSONInteger int64 = 9007199254740991

// Terms are the immutable operation terms after the enclosing authority
// transaction has derived and verified them. The digest commits to its full
// canonical offer, including grants, roster heads, scope, policy and lease.
type Terms struct {
	RelayID, GenerationID, OperationID     string
	FirstProfile, FirstDevice              string
	SecondProfile, SecondDevice            string
	PredecessorDigest                      string
	PredecessorFence                       int64
	FirstRevision, SecondRevision          int64
	FirstGrant, SecondGrant                string
	FirstRoster, SecondRoster              string
	Scope, PolicyDigest, Challenge         string
	TermsDigest                            string
	ChallengeExpiresAtMS, LeaseExpiresAtMS int64
}

// Predecessor is captured while the confirmed consent, its canonical offer
// and both directed routes are live. Its terms remain a generation tombstone
// after expiry. Capture validates against current authority in the same tx.
type Predecessor struct {
	RelayID, GenerationID         string
	FirstProfile, FirstDevice     string
	SecondProfile, SecondDevice   string
	ConsentDigest                 string
	ConsentFence                  int64
	OfferDigest                   string
	FirstRevision, SecondRevision int64
	FirstGrant, SecondGrant       string
	FirstRoster, SecondRoster     string
	ExpiresAtMS                   int64
}

func (p Predecessor) valid() bool {
	return hex64.MatchString(p.RelayID) && hex64.MatchString(p.GenerationID) &&
		hex64.MatchString(p.ConsentDigest) && hex64.MatchString(p.OfferDigest) &&
		hex64.MatchString(p.FirstGrant) && hex64.MatchString(p.SecondGrant) &&
		hex64.MatchString(p.FirstRoster) && hex64.MatchString(p.SecondRoster) &&
		hex64.MatchString(p.FirstProfile) && hex64.MatchString(p.FirstDevice) &&
		hex64.MatchString(p.SecondProfile) && hex64.MatchString(p.SecondDevice) &&
		p.FirstProfile < p.SecondProfile && p.ConsentFence >= 0 && p.ConsentFence <= maxSafeJSONInteger &&
		p.FirstRevision >= 0 && p.FirstRevision <= maxSafeJSONInteger &&
		p.SecondRevision >= 0 && p.SecondRevision <= maxSafeJSONInteger &&
		p.ExpiresAtMS > 0 && p.ExpiresAtMS <= maxSafeJSONInteger
}

// CapturePredecessor accepts only a live, fully confirmed non-revoked row.
// validate must compare the canonical offer, route revisions and grants in tx.
// Existing evidence is immutable; its exact retry is allowed. Callers must
// roll back their transaction if any ledger method returns an error.
func CapturePredecessor(ctx context.Context, tx *sql.Tx, p Predecessor, nowMS int64,
	maxRows int, validate func(context.Context, *sql.Tx, Predecessor) error) error {
	if tx == nil || !p.valid() || nowMS <= 0 || nowMS >= p.ExpiresAtMS || maxRows <= 0 || validate == nil {
		return ErrDenied
	}
	if err := validate(ctx, tx, p); err != nil {
		return err
	}
	var existing Predecessor
	err := tx.QueryRowContext(ctx, `SELECT relay_id,generation_id,first_profile,first_device,second_profile,second_device,
		consent_digest,consent_fence,offer_digest,first_revision,second_revision,
		first_grant,second_grant,first_roster,second_roster,expires_at_ms
		FROM main.relay_direct_pair_predecessors WHERE relay_id=? AND generation_id=?
		AND first_profile=? AND first_device=? AND second_profile=? AND second_device=? AND consent_digest=?`,
		p.RelayID, p.GenerationID, p.FirstProfile, p.FirstDevice, p.SecondProfile, p.SecondDevice, p.ConsentDigest).
		Scan(&existing.RelayID, &existing.GenerationID, &existing.FirstProfile, &existing.FirstDevice,
			&existing.SecondProfile, &existing.SecondDevice, &existing.ConsentDigest, &existing.ConsentFence,
			&existing.OfferDigest, &existing.FirstRevision, &existing.SecondRevision, &existing.FirstGrant,
			&existing.SecondGrant, &existing.FirstRoster, &existing.SecondRoster, &existing.ExpiresAtMS)
	if err == nil {
		if existing == p {
			return nil
		}
		return ErrDenied
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO main.relay_direct_pair_predecessors
		(relay_id,generation_id,first_profile,first_device,second_profile,second_device,
		 consent_digest,consent_fence,offer_digest,first_revision,second_revision,
		 first_grant,second_grant,first_roster,second_roster,expires_at_ms)
		SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,? WHERE
		(SELECT count(*) FROM main.relay_direct_pair_predecessors WHERE relay_id=? AND generation_id=?) < ?`,
		p.RelayID, p.GenerationID, p.FirstProfile, p.FirstDevice, p.SecondProfile, p.SecondDevice,
		p.ConsentDigest, p.ConsentFence, p.OfferDigest, p.FirstRevision, p.SecondRevision,
		p.FirstGrant, p.SecondGrant, p.FirstRoster, p.SecondRoster, p.ExpiresAtMS,
		p.RelayID, p.GenerationID, maxRows)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return ErrDenied
	}
	return nil
}

func (t Terms) valid() bool {
	if !(hex64.MatchString(t.RelayID) && hex64.MatchString(t.GenerationID) &&
		hex64.MatchString(t.OperationID) && hex64.MatchString(t.PredecessorDigest) &&
		hex64.MatchString(t.FirstGrant) && hex64.MatchString(t.SecondGrant) &&
		hex64.MatchString(t.FirstRoster) && hex64.MatchString(t.SecondRoster) &&
		hex64.MatchString(t.PolicyDigest) && hex64.MatchString(t.Challenge) &&
		hex64.MatchString(t.TermsDigest) && t.Scope == "direct-text" &&
		hex64.MatchString(t.FirstProfile) && hex64.MatchString(t.FirstDevice) &&
		hex64.MatchString(t.SecondProfile) && hex64.MatchString(t.SecondDevice) && t.FirstProfile < t.SecondProfile &&
		t.PredecessorFence >= 0 && t.PredecessorFence <= maxSafeJSONInteger &&
		t.FirstRevision >= 0 && t.FirstRevision <= maxSafeJSONInteger &&
		t.SecondRevision >= 0 && t.SecondRevision <= maxSafeJSONInteger &&
		t.ChallengeExpiresAtMS > 0 && t.ChallengeExpiresAtMS <= maxSafeJSONInteger &&
		t.LeaseExpiresAtMS > t.ChallengeExpiresAtMS && t.LeaseExpiresAtMS <= maxSafeJSONInteger) {
		return false
	}
	digest, err := OfferDigest(t)
	return err == nil && digest == t.TermsDigest
}

// OfferDigest commits to every transport term in a domain separate from the
// original consent. Clients verify the same frame before recording an offer.
// It deliberately excludes local friendship and route preference metadata.
func OfferDigest(t Terms) (string, error) {
	frame, err := access.SignatureFrame(
		"pawtalk-relay-direct-pair-reauthorization-v1", "1",
		t.RelayID, t.GenerationID, t.OperationID,
		t.FirstProfile, t.FirstDevice, t.SecondProfile, t.SecondDevice,
		t.PredecessorDigest, strconv.FormatInt(t.PredecessorFence, 10),
		strconv.FormatInt(t.FirstRevision, 10), strconv.FormatInt(t.SecondRevision, 10),
		t.FirstGrant, t.SecondGrant, t.FirstRoster, t.SecondRoster,
		t.Scope, t.PolicyDigest, t.Challenge,
		strconv.FormatInt(t.ChallengeExpiresAtMS, 10), strconv.FormatInt(t.LeaseExpiresAtMS, 10),
	)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(frame)
	return hex.EncodeToString(sum[:]), nil
}

// State represents a durable ledger row. A committed result can be historical;
// callers must recheck current authority before granting any route permission.
type State struct {
	Terms
	Confirmations   int
	Status          string
	CommittedDigest string
}

func key(t Terms) []any { return []any{t.RelayID, t.GenerationID, t.OperationID} }

// Load reads a row within the caller's authority transaction.
func Load(ctx context.Context, tx *sql.Tx, t Terms) (State, error) {
	var s State
	if tx == nil || !hex64.MatchString(t.RelayID) || !hex64.MatchString(t.GenerationID) || !hex64.MatchString(t.OperationID) {
		return s, ErrDenied
	}
	err := tx.QueryRowContext(ctx, `SELECT relay_id,generation_id,operation_id,first_profile,first_device,
		second_profile,second_device,predecessor_digest,predecessor_fence,first_revision,second_revision,
		first_grant,second_grant,first_roster,second_roster,scope,policy_digest,challenge,
		terms_digest,challenge_expires_at_ms,lease_expires_at_ms,confirmations,status,committed_digest
		FROM main.relay_direct_pair_reauthorizations WHERE relay_id=? AND generation_id=? AND operation_id=?`,
		key(t)...).Scan(&s.RelayID, &s.GenerationID, &s.OperationID, &s.FirstProfile, &s.FirstDevice,
		&s.SecondProfile, &s.SecondDevice, &s.PredecessorDigest, &s.PredecessorFence,
		&s.FirstRevision, &s.SecondRevision, &s.FirstGrant, &s.SecondGrant,
		&s.FirstRoster, &s.SecondRoster, &s.Scope, &s.PolicyDigest, &s.Challenge,
		&s.TermsDigest, &s.ChallengeExpiresAtMS, &s.LeaseExpiresAtMS,
		&s.Confirmations, &s.Status, &s.CommittedDigest)
	if err != nil {
		return State{}, err
	}
	if !s.Terms.valid() {
		return State{}, ErrDenied
	}
	return s, nil
}

func sameTerms(a, b Terms) bool { return a == b }

// Create writes at most maxRows total operations for a generation. Terminal
// operation IDs remain tombstones; the cap never recycles them. The caller must
// verify the protected predecessor and current authority in this transaction.
// A historical retry returns its old status, not new route authority.
func Create(ctx context.Context, tx *sql.Tx, t Terms, nowMS int64, maxRows int,
	validate func(context.Context, *sql.Tx, Terms) error) (State, error) {
	if tx == nil || !t.valid() || nowMS <= 0 || maxRows <= 0 || validate == nil {
		return State{}, ErrDenied
	}
	prior, err := Load(ctx, tx, t)
	if err == nil {
		if sameTerms(prior.Terms, t) {
			if prior.Status == "pending" && nowMS >= t.ChallengeExpiresAtMS {
				return State{}, ErrDenied
			}
			return prior, nil
		}
		return State{}, ErrDenied
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return State{}, err
	}
	if nowMS >= t.ChallengeExpiresAtMS || nowMS >= t.LeaseExpiresAtMS {
		return State{}, ErrDenied
	}
	var predecessorExpiresAtMS int64
	err = tx.QueryRowContext(ctx, `SELECT expires_at_ms FROM main.relay_direct_pair_predecessors
		WHERE relay_id=? AND generation_id=? AND first_profile=? AND first_device=?
		AND second_profile=? AND second_device=? AND consent_digest=? AND consent_fence=?
		AND first_revision=? AND second_revision=? AND first_grant=? AND second_grant=?
		AND first_roster=? AND second_roster=?`,
		t.RelayID, t.GenerationID, t.FirstProfile, t.FirstDevice, t.SecondProfile, t.SecondDevice,
		t.PredecessorDigest, t.PredecessorFence, t.FirstRevision, t.SecondRevision,
		t.FirstGrant, t.SecondGrant, t.FirstRoster, t.SecondRoster).Scan(&predecessorExpiresAtMS)
	if errors.Is(err, sql.ErrNoRows) || nowMS < predecessorExpiresAtMS {
		return State{}, ErrDenied
	}
	if err != nil {
		return State{}, err
	}
	if err := validate(ctx, tx, t); err != nil {
		return State{}, err
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO main.relay_direct_pair_reauthorizations
		(relay_id,generation_id,operation_id,first_profile,first_device,second_profile,second_device,
		 predecessor_digest,predecessor_fence,first_revision,second_revision,
		 first_grant,second_grant,first_roster,second_roster,scope,policy_digest,challenge,
		 terms_digest,challenge_expires_at_ms,lease_expires_at_ms,confirmations,status,committed_digest)
		SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,'pending','' WHERE
		(SELECT count(*) FROM main.relay_direct_pair_reauthorizations WHERE relay_id=? AND generation_id=?) < ?`,
		t.RelayID, t.GenerationID, t.OperationID, t.FirstProfile, t.FirstDevice,
		t.SecondProfile, t.SecondDevice, t.PredecessorDigest, t.PredecessorFence,
		t.FirstRevision, t.SecondRevision, t.FirstGrant, t.SecondGrant,
		t.FirstRoster, t.SecondRoster, t.Scope, t.PolicyDigest, t.Challenge,
		t.TermsDigest, t.ChallengeExpiresAtMS, t.LeaseExpiresAtMS,
		t.RelayID, t.GenerationID, maxRows)
	if err != nil {
		return State{}, fmt.Errorf("create reauthorization: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return State{}, ErrDenied
	}
	return State{Terms: t, Status: "pending"}, nil
}

// Vote records one authenticated exact-device vote. validate checks current
// grants, roster, non-revoked predecessor and every bound term in the same
// transaction. commit atomically installs both directed permissions and returns
// their new consent digest. Neither callback may perform network operations.
func Vote(ctx context.Context, tx *sql.Tx, t Terms, actorProfile, actorDevice string, nowMS int64,
	validate func(context.Context, *sql.Tx, Terms) error,
	commit func(context.Context, *sql.Tx, Terms) (string, error)) (State, error) {
	if tx == nil || !t.valid() || validate == nil || commit == nil || nowMS <= 0 {
		return State{}, ErrDenied
	}
	s, err := Load(ctx, tx, t)
	if err != nil {
		return State{}, err
	}
	if !sameTerms(s.Terms, t) || s.Status != "pending" || nowMS >= t.ChallengeExpiresAtMS {
		return State{}, ErrDenied
	}
	bit := 0
	if actorProfile == t.FirstProfile && actorDevice == t.FirstDevice {
		bit = 1
	} else if actorProfile == t.SecondProfile && actorDevice == t.SecondDevice {
		bit = 2
	} else {
		return State{}, ErrDenied
	}
	if err := validate(ctx, tx, t); err != nil {
		return State{}, err
	}
	if s.Confirmations&bit != 0 {
		return s, nil
	}
	newMask := s.Confirmations | bit
	if newMask == 3 {
		digest, err := commit(ctx, tx, t)
		if err != nil {
			return State{}, err
		}
		if !hex64.MatchString(digest) {
			return State{}, ErrDenied
		}
		result, err := tx.ExecContext(ctx, `UPDATE main.relay_direct_pair_reauthorizations
			SET confirmations=3,status='committed',committed_digest=?
			WHERE relay_id=? AND generation_id=? AND operation_id=? AND status='pending' AND confirmations=?`,
			append([]any{digest}, append(key(t), s.Confirmations)...)...)
		if err != nil {
			return State{}, err
		}
		n, err := result.RowsAffected()
		if err != nil || n != 1 {
			return State{}, ErrDenied
		}
		s.Status, s.CommittedDigest = "committed", digest
	} else {
		result, err := tx.ExecContext(ctx, `UPDATE main.relay_direct_pair_reauthorizations
			SET confirmations=? WHERE relay_id=? AND generation_id=? AND operation_id=?
			AND status='pending' AND confirmations=?`,
			append([]any{newMask}, append(key(t), s.Confirmations)...)...)
		if err != nil {
			return State{}, err
		}
		n, err := result.RowsAffected()
		if err != nil || n != 1 {
			return State{}, ErrDenied
		}
	}
	s.Confirmations = newMask
	return s, nil
}

// Terminalize must run in the same authority transaction as an explicit
// revoke/roster/grant change. It deliberately does not validate the former
// active consent, which may have just been revoked in that transaction.
func Terminalize(ctx context.Context, tx *sql.Tx, t Terms) error {
	if tx == nil || !t.valid() {
		return ErrDenied
	}
	_, err := tx.ExecContext(ctx, `UPDATE main.relay_direct_pair_reauthorizations SET status='invalidated'
		WHERE relay_id=? AND generation_id=? AND operation_id=? AND status='pending'`, key(t)...)
	return err
}

// Expire releases the pending-pair uniqueness only when trusted time has
// passed; expiry itself must be included in the Host authority transition.
func Expire(ctx context.Context, tx *sql.Tx, t Terms, nowMS int64) error {
	if tx == nil || !t.valid() || nowMS < t.ChallengeExpiresAtMS {
		return ErrDenied
	}
	_, err := tx.ExecContext(ctx, `UPDATE main.relay_direct_pair_reauthorizations SET status='expired'
		WHERE relay_id=? AND generation_id=? AND operation_id=? AND status='pending'
		AND challenge_expires_at_ms<=?`, append(key(t), nowMS)...)
	return err
}
