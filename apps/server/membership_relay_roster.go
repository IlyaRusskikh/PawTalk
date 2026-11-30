package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

var errRelayRosterDenied = errors.New("relay device roster unavailable")

const relayRosterProofLimit = 8192
const maxRosterNumber = 1<<53 - 1

type relayRosterDevice struct {
	DeviceID  string `json:"deviceId"`
	DeviceKey string `json:"deviceKey"`
}

type relayRosterApproval struct {
	WriterDevice    string `json:"writerDevice"`
	WriterKey       string `json:"writerKey"`
	AfterRevision   int64  `json:"afterRevision"`
	AfterDigest     string `json:"afterDigest"`
	FormerAuthority string `json:"formerAuthority"`
	ValidUntilMS    int64  `json:"validUntilMs"`
	Signature       string `json:"signature"`
}

type relayRosterRecord struct {
	Revision    int64               `json:"revision"`
	Predecessor string              `json:"predecessor"`
	ExpiresMS   int64               `json:"expiresAtMs"`
	Devices     []relayRosterDevice `json:"devices"`
	Signature   string              `json:"signature"`
}

type relayRosterProof struct {
	Version  int                 `json:"version"`
	Root     string              `json:"root"`
	Approval relayRosterApproval `json:"approval"`
	Record   relayRosterRecord   `json:"record"`
}

func (proof relayRosterProof) approvalFrame() ([]byte, error) {
	approval := proof.Approval
	return signatureFrame("pawtalk-friends-roster-writer-prototype-v2", proof.Root,
		approval.WriterDevice, approval.WriterKey, strconv.FormatInt(approval.AfterRevision, 10),
		approval.AfterDigest, approval.FormerAuthority, strconv.FormatInt(approval.ValidUntilMS, 10))
}

func (proof relayRosterProof) recordFrame(authority string) ([]byte, error) {
	record := proof.Record
	fields := []string{"pawtalk-friends-roster-prototype-v2", proof.Root, authority,
		strconv.FormatInt(record.Revision, 10), record.Predecessor, strconv.FormatInt(record.ExpiresMS, 10),
		strconv.Itoa(len(record.Devices))}
	for _, entry := range record.Devices {
		fields = append(fields, entry.DeviceID, entry.DeviceKey)
	}
	return signatureFrame(fields...)
}

type verifiedRelayRoster struct {
	proof     relayRosterProof
	profileID string
	authority string
	head      string
}

func signedRelayRosterDigest(publicKey []byte, frame []byte, encoded string) (string, error) {
	if len(encoded) != 86 {
		return "", errRelayRosterDenied
	}
	signature, err := decodeFixed(encoded, ed25519.SignatureSize)
	if err != nil || !ed25519.Verify(publicKey, frame, signature) {
		return "", errRelayRosterDenied
	}
	hash := sha256.New()
	hash.Write(frame)
	hash.Write(signature)
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func verifyRelayRoster(proof relayRosterProof) (verifiedRelayRoster, error) {
	approval, record := proof.Approval, proof.Record
	if proof.Version != 2 || len(proof.Root) != 43 || len(approval.WriterKey) != 43 ||
		approval.AfterRevision < 0 || record.Revision <= approval.AfterRevision || record.Revision > maxRosterNumber ||
		record.ExpiresMS <= 0 || record.ExpiresMS > approval.ValidUntilMS || approval.ValidUntilMS > maxRosterNumber ||
		len(record.Devices) == 0 || len(record.Devices) > 10 {
		return verifiedRelayRoster{}, errRelayRosterDenied
	}
	if (approval.AfterRevision == 0 && (approval.AfterDigest != "" || approval.FormerAuthority != "")) ||
		(approval.AfterRevision > 0 && (!validHexID(approval.AfterDigest, 64) || !validHexID(approval.FormerAuthority, 64))) ||
		(record.Revision == 1 && record.Predecessor != "") || (record.Revision > 1 && !validHexID(record.Predecessor, 64)) ||
		(record.Revision == approval.AfterRevision+1 && record.Predecessor != approval.AfterDigest) {
		return verifiedRelayRoster{}, errRelayRosterDenied
	}
	root, err := decodeFixed(proof.Root, ed25519.PublicKeySize)
	if err != nil || [ed25519.PublicKeySize]byte(root) == [ed25519.PublicKeySize]byte{} {
		return verifiedRelayRoster{}, errRelayRosterDenied
	}
	writer, err := decodeFixed(approval.WriterKey, ed25519.PublicKeySize)
	if err != nil || approval.WriterDevice != publicKeyID(writer) {
		return verifiedRelayRoster{}, errRelayRosterDenied
	}
	hasWriter := false
	previous := ""
	for _, entry := range record.Devices {
		if len(entry.DeviceKey) != 43 || entry.DeviceID <= previous {
			return verifiedRelayRoster{}, errRelayRosterDenied
		}
		key, err := decodeFixed(entry.DeviceKey, ed25519.PublicKeySize)
		if err != nil || [ed25519.PublicKeySize]byte(key) == [ed25519.PublicKeySize]byte{} || entry.DeviceID != publicKeyID(key) {
			return verifiedRelayRoster{}, errRelayRosterDenied
		}
		if entry.DeviceID == approval.WriterDevice {
			hasWriter = entry.DeviceKey == approval.WriterKey
		}
		previous = entry.DeviceID
	}
	if !hasWriter {
		return verifiedRelayRoster{}, errRelayRosterDenied
	}
	profileFrame, err := signatureFrame("pawtalk-friends-profile-id-v1", proof.Root)
	if err != nil {
		return verifiedRelayRoster{}, err
	}
	frame, err := proof.approvalFrame()
	if err != nil {
		return verifiedRelayRoster{}, err
	}
	authority, err := signedRelayRosterDigest(root, frame, approval.Signature)
	if err != nil {
		return verifiedRelayRoster{}, err
	}
	frame, err = proof.recordFrame(authority)
	if err != nil {
		return verifiedRelayRoster{}, err
	}
	head, err := signedRelayRosterDigest(writer, frame, record.Signature)
	if err != nil || head == record.Predecessor {
		return verifiedRelayRoster{}, errRelayRosterDenied
	}
	return verifiedRelayRoster{proof: proof, profileID: publicKeyID(profileFrame), authority: authority, head: head}, nil
}

type storedRelayRoster struct {
	verifiedRelayRoster
	beforeAuthority string
	quarantined     bool
}

func loadRelayRoster(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope, profileID string) (storedRelayRoster, error) {
	var stored storedRelayRoster
	var encoded string
	err := tx.QueryRowContext(ctx, `
		SELECT proof, before_authority, quarantined FROM relay_session_rosters
		WHERE relay_id = ? AND generation_id = ? AND profile_id = ?`,
		scope.RelayID, scope.GenerationID, profileID).Scan(&encoded, &stored.beforeAuthority, &stored.quarantined)
	if err != nil {
		return stored, err
	}
	var proof relayRosterProof
	if len(encoded) > relayRosterProofLimit || json.Unmarshal([]byte(encoded), &proof) != nil {
		return storedRelayRoster{}, errRelayRosterDenied
	}
	verified, err := verifyRelayRoster(proof)
	if err != nil || verified.profileID != profileID ||
		(proof.Record.Revision == 1 && stored.beforeAuthority != "") ||
		(proof.Record.Revision > 1 && !validHexID(stored.beforeAuthority, 64)) {
		return storedRelayRoster{}, errRelayRosterDenied
	}
	stored.verifiedRelayRoster = verified
	return stored, nil
}

type relayRosterDecision string

const (
	relayRosterAccepted    relayRosterDecision = "accepted"
	relayRosterUnchanged   relayRosterDecision = "unchanged"
	relayRosterQuarantined relayRosterDecision = "quarantined"
)

func transferredRelayRoster(candidate verifiedRelayRoster, revision int64, head, authority string) bool {
	approval := candidate.proof.Approval
	return approval.AfterRevision == revision && approval.AfterDigest == head && approval.FormerAuthority == authority
}

type authorizeRelayRosterObservation func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error

// The caller holds the generation fence. Authorization and mutation use the
// same immediate writer transaction. A quarantine decision must be committed,
// even though it disables access to the roster.
func observeRelayRoster(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, profileID string,
	now time.Time, maxWindow time.Duration, maxStoredProfiles int, proof relayRosterProof,
	authorize authorizeRelayRosterObservation) (relayRosterDecision, error) {
	return observeRelayRosterWithWindow(ctx, tx, scope, profileID, now, maxWindow, maxStoredProfiles, proof, false, authorize)
}

// Only a verified ancestry batch may use an expired proof as an intermediate
// record. The same transaction must install a live terminal proof so the
// intermediate record is never observable as an authorized directory head.
func observeRelayRosterWithWindow(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, profileID string,
	now time.Time, maxWindow time.Duration, maxStoredProfiles int, proof relayRosterProof,
	historical bool, authorize authorizeRelayRosterObservation) (relayRosterDecision, error) {
	if tx == nil || authorize == nil || !validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) ||
		!validHexID(profileID, 64) || now.UnixMilli() <= 0 || maxWindow.Milliseconds() <= 0 || maxStoredProfiles <= 0 {
		return "", errRelayRosterDenied
	}
	if err := authorize(ctx, tx, scope, profileID, now); err != nil {
		return "", err
	}
	proof.Record.Devices = slices.Clone(proof.Record.Devices)
	candidate, err := verifyRelayRoster(proof)
	if err != nil || candidate.profileID != profileID {
		return "", errRelayRosterDenied
	}
	known, err := loadRelayRoster(ctx, tx, scope, profileID)
	first := errors.Is(err, sql.ErrNoRows)
	if err != nil && !first {
		return "", err
	}
	if known.quarantined {
		return relayRosterQuarantined, nil
	}
	revision := proof.Record.Revision
	previousRevision := known.proof.Record.Revision
	predecessor := proof.Record.Predecessor
	conflict := false
	switch {
	case first:
		if revision != 1 {
			return "", errRelayRosterDenied
		}
	case revision == previousRevision:
		conflict = candidate.head != known.head
		if conflict && candidate.authority != known.authority && (predecessor != known.proof.Record.Predecessor ||
			(candidate.authority != known.beforeAuthority &&
				!transferredRelayRoster(candidate, revision-1, predecessor, known.beforeAuthority))) {
			return "", errRelayRosterDenied
		}
	case revision == previousRevision+1:
		if candidate.authority != known.authority && !transferredRelayRoster(candidate, previousRevision, known.head, known.authority) {
			return "", errRelayRosterDenied
		}
		conflict = predecessor != known.head
	default:
		return "", errRelayRosterDenied
	}
	if conflict {
		_, err := tx.ExecContext(ctx, `UPDATE relay_session_rosters SET quarantined = 1
			WHERE relay_id = ? AND generation_id = ? AND profile_id = ?`, scope.RelayID, scope.GenerationID, profileID)
		return relayRosterQuarantined, err
	}
	nowMS := now.UnixMilli()
	if (!historical && proof.Record.ExpiresMS <= nowMS) || proof.Record.ExpiresMS-nowMS > maxWindow.Milliseconds() {
		return "", errRelayRosterDenied
	}
	if candidate.head == known.head {
		return relayRosterUnchanged, nil
	}
	if first {
		var total int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM relay_session_rosters").Scan(&total); err != nil {
			return "", err
		}
		if total >= maxStoredProfiles {
			return "", errRelayRosterDenied
		}
	}
	encoded, err := json.Marshal(proof)
	if err != nil || len(encoded) > relayRosterProofLimit {
		return "", errRelayRosterDenied
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO relay_session_rosters (relay_id, generation_id, profile_id, proof, before_authority, quarantined)
		VALUES (?, ?, ?, ?, ?, 0)
		ON CONFLICT (relay_id, generation_id, profile_id)
		DO UPDATE SET proof = excluded.proof, before_authority = excluded.before_authority`,
		scope.RelayID, scope.GenerationID, profileID, string(encoded), known.authority)
	if err != nil {
		return "", err
	}
	if !first {
		if err := archiveRelayRoster(ctx, tx, scope, known.verifiedRelayRoster); err != nil {
			return "", err
		}
		if err := revokeRemovedRelayDeviceRoutes(ctx, tx, scope, profileID, known.proof.Record.Devices, proof.Record.Devices); err != nil {
			return "", err
		}
	}
	return relayRosterAccepted, nil
}

type relayRosterSessionWindow struct {
	Scope     relaypolicy.FriendCodeScope
	Head      string
	GrantID   string
	Allowed   relayRequestScope
	ExpiresMS int64
}

// The policy adapter independently establishes current host authority, exact
// grant lineage or request-only policy and the directory head for this scope.
// The signed roster alone cannot identify a higher, hidden revision.
type authorizeRelayRosterPolicy func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope,
	relaySessionClaim, relayRequestScope, time.Time) (relayRosterSessionWindow, error)

func relayRosterSessionAuthority(policy authorizeRelayRosterPolicy) authorizeRelaySession {
	return func(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
		claim relaySessionClaim, required relayRequestScope, now time.Time) (relaySessionAuthority, error) {
		if policy == nil {
			return relaySessionAuthority{}, errRelayRosterDenied
		}
		window, err := policy(ctx, tx, scope, claim, required, now)
		if err != nil {
			return relaySessionAuthority{}, err
		}
		authority, err := verifyRelayRosterSessionWindow(ctx, tx, scope, claim, required, window, now)
		if err != nil {
			return relaySessionAuthority{}, err
		}
		if window.GrantID != "" {
			grantExpiry, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), claim.ProfileID, window.GrantID)
			if err != nil {
				return relaySessionAuthority{}, errRelayRosterDenied
			}
			authority.ExpiresMS = min(authority.ExpiresMS, grantExpiry)
		}
		return authority, nil
	}
}

func verifyRelayRosterSessionWindow(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
	claim relaySessionClaim, required relayRequestScope, window relayRosterSessionWindow, now time.Time) (relaySessionAuthority, error) {
	if window.Scope != scope || window.Head != claim.RosterHead || window.Allowed&required != required ||
		window.ExpiresMS <= now.UnixMilli() || (required&(relayRequestReceive|relayDirectSend|relayDirectReceive) != 0 && window.GrantID == "") {
		return relaySessionAuthority{}, errRelayRosterDenied
	}
	current, err := loadRelayRoster(ctx, tx, scope, claim.ProfileID)
	if err != nil || current.quarantined || current.head != window.Head || current.proof.Record.ExpiresMS <= now.UnixMilli() {
		return relaySessionAuthority{}, errRelayRosterDenied
	}
	for _, entry := range current.proof.Record.Devices {
		if entry.DeviceID == claim.DeviceID {
			// The loaded proof has already verified the canonical key and ID.
			key, err := decodeFixed(entry.DeviceKey, ed25519.PublicKeySize)
			if err != nil {
				return relaySessionAuthority{}, errRelayRosterDenied
			}
			return relaySessionAuthority{Scope: scope, GrantID: window.GrantID, DeviceKey: [ed25519.PublicKeySize]byte(key),
				Allowed: required, ExpiresMS: min(window.ExpiresMS, current.proof.Record.ExpiresMS)}, nil
		}
	}
	return relaySessionAuthority{}, errRelayRosterDenied
}

// The owner supplies the allowed scopes and the session gate supplies the
// verified Host snapshot. A session establishes a device under one exact
// grant; each mailbox operation still checks its own addressed permission.
func relayLedgerSessionAuthority(allowed relayRequestScope) authorizeSelectedRelaySession {
	return func(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
		claim relaySessionClaim, required relayRequestScope, selection relaySessionGrantSelection, now time.Time) (relaySessionAuthority, error) {
		if !allowed.valid() || allowed.ownDevice() || !required.valid() || required.ownDevice() ||
			allowed&required != required {
			return relaySessionAuthority{}, errRelayRosterDenied
		}
		grant := selection.issuedGrantID
		var expiry int64
		var err error
		if grant == "" {
			grant, expiry, err = relaypolicy.UniqueActiveGrant(ctx, tx, now.UnixMilli(), claim.ProfileID)
		} else {
			expiry, err = relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), claim.ProfileID, grant)
		}
		if err != nil {
			return relaySessionAuthority{}, errRelayRosterDenied
		}
		return verifyRelayRosterSessionWindow(ctx, tx, scope, claim, required,
			relayRosterSessionWindow{Scope: scope, Head: claim.RosterHead, GrantID: grant, Allowed: allowed, ExpiresMS: expiry}, now)
	}
}
