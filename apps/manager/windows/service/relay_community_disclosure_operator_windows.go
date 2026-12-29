//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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

func parseWindowsCommunityDisclosureArmCommand(raw string) (windowsCommunityDisclosureArmCommand, bool) {
	var denied windowsCommunityDisclosureArmCommand
	if len(raw) == 0 || len(raw) > 1024 || rejectDuplicateJSON([]byte(raw)) != nil {
		return denied, false
	}
	var command windowsCommunityDisclosureArmCommand
	if json.Unmarshal([]byte(raw), &command) != nil || command.Action != "arm" ||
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
