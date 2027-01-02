//go:build windows

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"

	"pawtalk/manager-host/relayfloor"
)

// The decision proof reuses the explicitly provisioned Host issuer, without
// requiring the optional Community disclosure journal to be activated.
func (owner *windowsRelayResidentOwner) friendDecisionLaunchKey(ctx context.Context,
	active *windowsRelayPinnedCommunitySession) string {
	if owner == nil || ctx == nil || ctx.Err() != nil || active == nil || !active.plan.native ||
		!active.live() || active.session == nil {
		return ""
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return ""
	}
	defer lease.close()
	dir, err := openWindowsRelayFloorDirectoryReadOnly(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return ""
	}
	defer dir.close()
	snapshot, err := dir.readHostVerifiedSnapshot(owner.root)
	if err != nil || snapshot.state != windowsRelayFloorClean {
		return ""
	}
	floor, err := relayfloor.Decode(snapshot.raw)
	binding := active.plan.binding
	if err != nil || (floor.MinimumProtocol != 5 && floor.MinimumProtocol != 6 &&
		!(floor.MinimumProtocol == 8 && windowsRelayF7LeaseMarkerStartupQualified)) ||
		floor.Project != binding.Project ||
		floor.Authority.RelayID != binding.RelayID || floor.Authority.Generation != binding.Generation ||
		floor.Authority.Pending != nil || floor.Authority.Quarantined != nil ||
		floor.Authority.Reset != nil || floor.Authority.GenesisAvailable != nil ||
		verifyWindowsRelayProtocolMigrationEvidenceHeld(lease, dir, owner.root, snapshot, floor) != nil {
		return ""
	}
	policy, err := readWindowsRelayDenyPolicyDocument(lease, binding.Project, binding.RelayID, binding.Generation)
	if err != nil {
		return ""
	}
	defer clear(policy.key[:])
	head, valid := windowsRelayDenyPolicyHead(policy.state["head"])
	if !valid || policy.state["pending"] != nil || head.floor() != floor.Authority.Committed {
		return ""
	}
	identity, err := localWindowsRelaySystem()
	if err != nil || !active.live() || ctx.Err() != nil {
		return ""
	}
	seed, err := windowsCommunityDisclosureReadIssuer(lease.control, identity)
	if err != nil {
		return ""
	}
	defer clear(seed)
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)
	encoded := base64.RawURLEncoding.EncodeToString(public)
	clear(private)
	return encoded
}
