//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

var errWindowsCommunityDisclosureOperator = errors.New("Windows Community disclosure arm denied")

type windowsCommunityDisclosureArmCommand struct {
	Action string                          `json:"action"`
	Scope  windowsCommunityDisclosureScope `json:"scope"`
}

type windowsCommunityDisclosureBootPlan struct {
	Scope       windowsCommunityDisclosureScope `json:"scope"`
	OperationID string                          `json:"operationId"`
}

const windowsCommunityDisclosureMigrationFile = "migration.intent"

type windowsCommunityDisclosureMigrationIntent struct {
	Schema       int                             `json:"schema"`
	Scope        windowsCommunityDisclosureScope `json:"scope"`
	OperationID  string                          `json:"operationId"`
	ExpectedHead windowsCommunityDisclosureHead  `json:"expectedHead"`
}

func windowsCommunityDisclosureReadMigration(journal *windowsCommunityDisclosureJournal) (windowsCommunityDisclosureMigrationIntent, error) {
	var denied windowsCommunityDisclosureMigrationIntent
	if journal == nil {
		return denied, errWindowsCommunityDisclosureOperator
	}
	path := filepath.Join(journal.root, windowsCommunityDisclosureMigrationFile)
	raw, err := windowsRelayCapacityReadProtected(path, journal.owner, 2048)
	if err != nil {
		return denied, errWindowsCommunityDisclosureOperator
	}
	return decodeWindowsCommunityDisclosureMigration(raw)
}

func decodeWindowsCommunityDisclosureMigration(raw []byte) (windowsCommunityDisclosureMigrationIntent, error) {
	var denied windowsCommunityDisclosureMigrationIntent
	if rejectDuplicateJSON(raw) != nil || json.Unmarshal(raw, &denied) != nil ||
		denied.Schema != 1 || !windowsRelayLaunchHex(denied.OperationID, 64) {
		return denied, errWindowsCommunityDisclosureOperator
	}
	canonical, err := json.Marshal(denied)
	if err != nil || !bytes.Equal(canonical, raw) {
		return denied, errWindowsCommunityDisclosureOperator
	}
	return denied, nil
}

// The manager must deliver the exact one-use Host intent to the pinned child
// before publishing its bootstrap pipe. Any ambiguous journal stays closed.
func (owner *windowsRelayResidentOwner) armedCommunityDisclosureBootPlan(ctx context.Context,
	active *windowsRelayPinnedCommunitySession) *windowsCommunityDisclosureBootPlan {
	if owner == nil || active == nil || !active.plan.native || !active.live() || ctx.Err() != nil {
		return nil
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil
	}
	defer lease.close()
	identity, err := localWindowsRelaySystem()
	if err != nil {
		return nil
	}
	journal, err := newWindowsCommunityDisclosureJournal(lease.control, identity)
	if err != nil {
		return nil
	}
	record, err := journal.read()
	if err != nil || record.Phase != "armed" || !windowsRelayLaunchHex(record.OperationID, 64) ||
		record.Scope.Project != active.plan.binding.Project ||
		record.Scope.RelayID != active.plan.binding.RelayID ||
		record.Scope.GenerationID != active.plan.binding.Generation ||
		active.verifyDisclosureVirginScope(ctx, record.Scope) != nil || !active.live() {
		return nil
	}
	return &windowsCommunityDisclosureBootPlan{Scope: record.Scope, OperationID: record.OperationID}
}

// The issuer is optional launch metadata, never a substitute for a current
// Host observation. Read it only from the protected LocalSystem root for the
// exact pinned scope. A missing or ambiguous record leaves v3 disclosure off.
func (owner *windowsRelayResidentOwner) communityDisclosureLaunchKey(ctx context.Context,
	active *windowsRelayPinnedCommunitySession) string {
	if owner == nil || active == nil || !active.plan.native || !active.live() || ctx.Err() != nil {
		return ""
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return ""
	}
	defer lease.close()
	identity, err := localWindowsRelaySystem()
	if err != nil {
		return ""
	}
	journal, err := newWindowsCommunityDisclosureJournal(lease.control, identity)
	if err != nil {
		return ""
	}
	record, err := journal.read()
	if err != nil || record.Scope.Project != active.plan.binding.Project ||
		record.Scope.RelayID != active.plan.binding.RelayID ||
		record.Scope.GenerationID != active.plan.binding.Generation ||
		!((record.Phase == "clean" && record.RuntimeID == "") ||
			(record.Phase == "armed" && active.session.disclosure != nil &&
				record.OperationID == active.session.disclosure.OperationID)) {
		return ""
	}
	seed, err := windowsCommunityDisclosureReadIssuer(lease.control, identity)
	if err != nil {
		return ""
	}
	defer clear(seed)
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)
	wire := base64.RawURLEncoding.EncodeToString(public)
	clear(private)
	return wire
}

func (owner *windowsRelayResidentOwner) communityDisclosureMigrationForLaunch(ctx context.Context,
	active *windowsRelayPinnedCommunitySession) string {
	if owner == nil || active == nil || !active.plan.native || !active.live() || ctx.Err() != nil {
		return ""
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return ""
	}
	defer lease.close()
	identity, err := localWindowsRelaySystem()
	if err != nil {
		return ""
	}
	journal, err := newWindowsCommunityDisclosureJournal(lease.control, identity)
	if err != nil {
		return ""
	}
	record, err := journal.read()
	if err != nil || record.Phase != "clean" || record.RuntimeID != "" || record.Committed == nil ||
		record.Scope.Project != active.plan.binding.Project || record.Scope.RelayID != active.plan.binding.RelayID ||
		record.Scope.GenerationID != active.plan.binding.Generation {
		return ""
	}
	intent, err := windowsCommunityDisclosureReadMigration(journal)
	if err != nil || intent.Scope != record.Scope || intent.ExpectedHead != *record.Committed {
		return ""
	}
	return intent.OperationID
}

func (owner *windowsRelayResidentOwner) armCommunityDisclosureMigration(ctx context.Context,
	command windowsCommunityDisclosureArmCommand, authorizedOperator func() bool) ([]byte, error) {
	if owner == nil || ctx == nil || ctx.Err() != nil || authorizedOperator == nil || !authorizedOperator() ||
		owner.life.Err() != nil {
		return nil, errWindowsCommunityDisclosureOperator
	}
	active := owner.communityCurrent.Load()
	if active == nil || !active.live() || !active.plan.native ||
		active.plan.binding.Project != command.Scope.Project || active.plan.binding.RelayID != command.Scope.RelayID ||
		active.plan.binding.Generation != command.Scope.GenerationID {
		return nil, errWindowsCommunityDisclosureOperator
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsCommunityDisclosureOperator
	}
	defer lease.close()
	identity, err := localWindowsRelaySystem()
	if err != nil || !authorizedOperator() || !active.live() {
		return nil, errWindowsCommunityDisclosureOperator
	}
	journal, err := newWindowsCommunityDisclosureJournal(lease.control, identity)
	if err != nil {
		return nil, errWindowsCommunityDisclosureOperator
	}
	record, err := journal.read()
	if err != nil || record.Phase != "clean" || record.Committed == nil ||
		record.Scope != command.Scope ||
		(record.RuntimeID != "" && record.RuntimeID != active.plan.binding.RuntimeID) {
		return nil, errWindowsCommunityDisclosureOperator
	}
	seed, err := windowsCommunityDisclosureReadIssuer(lease.control, identity)
	if err != nil {
		return nil, errWindowsCommunityDisclosureOperator
	}
	clear(seed)
	var operation [32]byte
	if _, err := rand.Read(operation[:]); err != nil {
		return nil, errWindowsCommunityDisclosureOperator
	}
	intent := windowsCommunityDisclosureMigrationIntent{Schema: 1, Scope: record.Scope,
		OperationID: hex.EncodeToString(operation[:]), ExpectedHead: *record.Committed}
	raw, err := json.Marshal(intent)
	if err != nil || !active.live() || !authorizedOperator() {
		return nil, errWindowsCommunityDisclosureOperator
	}
	path := filepath.Join(journal.root, windowsCommunityDisclosureMigrationFile)
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return nil, errWindowsCommunityDisclosureOperator
	}
	if windowsRelayCapacityCreateProtected(path, identity, raw) != nil ||
		windowsRelayCapacityFlushRoot(journal.root, identity) != nil {
		return nil, errWindowsCommunityDisclosureOperator
	}
	return json.Marshal(struct {
		Phase       string                          `json:"phase"`
		Scope       windowsCommunityDisclosureScope `json:"scope"`
		OperationID string                          `json:"operationId"`
	}{"MIGRATION_ARMED", record.Scope, intent.OperationID})
}

func parseWindowsCommunityDisclosureArmCommand(raw string) (windowsCommunityDisclosureArmCommand, bool) {
	var denied windowsCommunityDisclosureArmCommand
	if len(raw) == 0 || len(raw) > 1024 || rejectDuplicateJSON([]byte(raw)) != nil {
		return denied, false
	}
	var command windowsCommunityDisclosureArmCommand
	if json.Unmarshal([]byte(raw), &command) != nil ||
		(command.Action != "arm" && command.Action != "migrate") ||
		!strings.HasPrefix(command.Scope.Project, "pawtalk-") ||
		!windowsRelayLaunchHex(strings.TrimPrefix(command.Scope.Project, "pawtalk-"), 12) ||
		!windowsRelayLaunchHex(command.Scope.ServerID, 32) ||
		!windowsRelayLaunchHex(command.Scope.CutoverDigest, 64) ||
		!windowsRelayLaunchHex(command.Scope.RelayID, 64) ||
		!windowsRelayLaunchHex(command.Scope.GenerationID, 64) {
		return denied, false
	}
	canonical, err := json.Marshal(command)
	return command, err == nil && bytes.Equal(canonical, []byte(raw))
}

// The elevated operator talks to the existing LocalSystem service, which
// independently checks the exact pinned process, installed SQLite scope and
// protected Host storage. This never grants a public disclosure route.
func (owner *windowsRelayResidentOwner) armCommunityDisclosure(ctx context.Context,
	raw string, authorizedOperator func() bool) ([]byte, error) {
	command, valid := parseWindowsCommunityDisclosureArmCommand(raw)
	if valid && command.Action == "migrate" {
		return owner.armCommunityDisclosureMigration(ctx, command, authorizedOperator)
	}
	if !valid || owner == nil || ctx == nil || ctx.Err() != nil ||
		authorizedOperator == nil || !authorizedOperator() || owner.life.Err() != nil {
		return nil, errWindowsCommunityDisclosureOperator
	}
	active := owner.communityCurrent.Load()
	if active == nil || !active.live() || !active.plan.native ||
		active.plan.binding.Project != command.Scope.Project ||
		active.plan.binding.RelayID != command.Scope.RelayID ||
		active.plan.binding.Generation != command.Scope.GenerationID ||
		active.verifyDisclosureVirginScope(ctx, command.Scope) != nil || !authorizedOperator() ||
		owner.communityCurrent.Load() != active || !active.live() {
		return nil, errWindowsCommunityDisclosureOperator
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsCommunityDisclosureOperator
	}
	defer lease.close()
	identity, err := localWindowsRelaySystem()
	if err != nil || !authorizedOperator() || !active.live() {
		return nil, errWindowsCommunityDisclosureOperator
	}
	if prior, err := windowsCommunityDisclosureReadIssuer(lease.control, identity); err != nil {
		if windowsCommunityDisclosureProvisionIssuer(lease, identity) != nil {
			return nil, errWindowsCommunityDisclosureOperator
		}
	} else {
		clear(prior)
	}
	seed, err := windowsCommunityDisclosureReadIssuer(lease.control, identity)
	if err != nil {
		return nil, errWindowsCommunityDisclosureOperator
	}
	defer clear(seed)
	private := ed25519.NewKeyFromSeed(seed)
	public := bytes.Clone(private.Public().(ed25519.PublicKey))
	clear(private)
	keyID := sha256.Sum256(public)
	var operation [32]byte
	if _, err := rand.Read(operation[:]); err != nil {
		return nil, errWindowsCommunityDisclosureOperator
	}
	operationID := hex.EncodeToString(operation[:])
	journal, err := newWindowsCommunityDisclosureJournal(lease.control, identity)
	if err != nil || active.verifyDisclosureVirginScope(ctx, command.Scope) != nil ||
		!authorizedOperator() || !active.live() ||
		journal.arm(lease, command.Scope, operationID) != nil {
		return nil, errWindowsCommunityDisclosureOperator
	}
	return json.Marshal(struct {
		Phase       string                          `json:"phase"`
		Scope       windowsCommunityDisclosureScope `json:"scope"`
		OperationID string                          `json:"operationId"`
		IssuerKeyID string                          `json:"issuerKeyId"`
	}{"ARMED", command.Scope, operationID, hex.EncodeToString(keyID[:])})
}

// Export is read-only and available only for a currently pinned, independently
// verified CLEAN Host runtime. Client imports this bundle through an operator
// controlled path, never from an untrusted Relay HTTP response.
func (owner *windowsRelayResidentOwner) communityDisclosureBundle(ctx context.Context) ([]byte, error) {
	bundle, reason := owner.communityDisclosureBundleWithReason(ctx)
	if reason != "" {
		return nil, errWindowsCommunityDisclosureOperator
	}
	return bundle, nil
}

func (owner *windowsRelayResidentOwner) communityDisclosureBundleWithReason(ctx context.Context) ([]byte, windowsCommunityDisclosureBundleReason) {
	if owner == nil || ctx == nil || ctx.Err() != nil || owner.life.Err() != nil {
		return nil, windowsCommunityDisclosureBundleHostUnavailable
	}
	active := owner.communityCurrent.Load()
	if active == nil || !active.live() || !active.plan.native {
		return nil, windowsCommunityDisclosureBundleRuntimeUnavailable
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, windowsCommunityDisclosureBundleHostUnavailable
	}
	defer lease.close()
	identity, err := localWindowsRelaySystem()
	if err != nil {
		return nil, windowsCommunityDisclosureBundleHostUnavailable
	}
	journal, err := newWindowsCommunityDisclosureJournal(lease.control, identity)
	if err != nil {
		return nil, windowsCommunityDisclosureBundleHostUnavailable
	}
	record, err := journal.read()
	if err != nil {
		return nil, windowsCommunityDisclosureBundleHostUnavailable
	}
	if reason := windowsCommunityDisclosureBundleStateReason(record, active.plan.binding); reason != "" {
		return nil, reason
	}
	first := windowsCommunityGuardLiveInstance(owner.observeNativeCommunityRuntime(ctx,
		windowsRelayCommunityGuardObservation, ""), record, active.plan.binding)
	if first == "" {
		return nil, windowsCommunityDisclosureBundleRuntimeUnavailable
	}
	if active.verifyDisclosureProjection(ctx, record.Scope, *record.Committed) != nil {
		return nil, windowsCommunityDisclosureBundleProjectionFailed
	}
	second := windowsCommunityGuardLiveInstance(owner.observeNativeCommunityRuntime(ctx,
		windowsRelayCommunityGuardObservation, ""), record, active.plan.binding)
	if second == "" || second != first {
		return nil, windowsCommunityDisclosureBundleRuntimeUnavailable
	}
	if !active.live() || ctx.Err() != nil {
		return nil, windowsCommunityDisclosureBundleRuntimeUnavailable
	}
	seed, err := windowsCommunityDisclosureReadIssuer(lease.control, identity)
	if err != nil {
		return nil, windowsCommunityDisclosureBundleIssuerFailed
	}
	defer clear(seed)
	private := ed25519.NewKeyFromSeed(seed)
	public := bytes.Clone(private.Public().(ed25519.PublicKey))
	clear(private)
	bundle, err := windowsCommunityDisclosurePublicBundle(record.Scope, public)
	if err != nil {
		return nil, windowsCommunityDisclosureBundleIssuerFailed
	}
	if !active.live() || ctx.Err() != nil {
		return nil, windowsCommunityDisclosureBundleRuntimeUnavailable
	}
	return bundle, ""
}

func windowsCommunityDisclosurePublicBundle(scope windowsCommunityDisclosureScope,
	public ed25519.PublicKey) ([]byte, error) {
	if !strings.HasPrefix(scope.Project, "pawtalk-") ||
		!windowsRelayLaunchHex(strings.TrimPrefix(scope.Project, "pawtalk-"), 12) ||
		!windowsRelayLaunchHex(scope.ServerID, 32) ||
		!windowsRelayLaunchHex(scope.CutoverDigest, 64) ||
		!windowsRelayLaunchHex(scope.RelayID, 64) ||
		!windowsRelayLaunchHex(scope.GenerationID, 64) || len(public) != ed25519.PublicKeySize {
		return nil, errWindowsCommunityDisclosureOperator
	}
	keyID := sha256.Sum256(public)
	return json.Marshal(struct {
		Version     int                             `json:"version"`
		Scope       windowsCommunityDisclosureScope `json:"scope"`
		PublicKey   string                          `json:"publicKey"`
		IssuerKeyID string                          `json:"issuerKeyId"`
	}{1, scope, base64.RawURLEncoding.EncodeToString(public), hex.EncodeToString(keyID[:])})
}
