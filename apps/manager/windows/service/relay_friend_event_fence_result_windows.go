//go:build windows

package main

import (
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"time"

	"pawtalk/manager-host/relayfloor"
)

// The earlier begin/finish challenge has consumed its nonce and authenticated
// the pinned Server's COMPLETE read. Recheck Host CLEAN8 and policy while
// holding the Host lock before turning that evidence into a signed result.
func (owner *windowsRelayResidentOwner) signWindowsFriendEventFenceCompletedResult(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, proof windowsFriendEventFenceFrame,
	response []byte, secret [32]byte, live func() bool) ([]byte, error) {
	if owner == nil || active == nil || ctx == nil || ctx.Err() != nil ||
		live == nil || !live() || !active.live() || active.host == nil ||
		!active.host.matchesPinnedProcess() || owner.communityCurrent.Load() != active ||
		proof.Phase != "COMPLETE" || proof.ReceiptCount == nil {
		return nil, errWindowsFriendEventFence
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsFriendEventFence
	}
	defer lease.close()
	dir, err := openWindowsRelayFloorDirectoryReadOnly(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return nil, errWindowsFriendEventFence
	}
	defer dir.close()
	snapshot, err := dir.readHostVerifiedSnapshot(owner.root)
	floor, decodeErr := relayfloor.Decode(snapshot.raw)
	if err != nil || decodeErr != nil || snapshot.state != windowsRelayFloorClean ||
		floor.MinimumProtocol != 8 || !windowsRelayF7LeaseMarkerStartupQualified ||
		floor.Project != proof.Binding.Project ||
		floor.Authority.RelayID != proof.Binding.RelayID ||
		floor.Authority.Generation != proof.Binding.Generation ||
		floor.Authority.Committed != windowsRelayMigrationFloorHead(proof.Head) ||
		floor.Authority.Pending != nil || floor.Authority.Quarantined != nil ||
		floor.Authority.Reset != nil || floor.Authority.GenesisAvailable != nil ||
		verifyWindowsRelayProtocolMigrationEvidenceHeld(lease, dir, owner.root, snapshot, floor) != nil {
		return nil, errWindowsFriendEventFence
	}
	policy, err := readWindowsRelayDenyPolicyDocument(lease, proof.Binding.Project,
		proof.Binding.RelayID, proof.Binding.Generation)
	if err != nil {
		return nil, errWindowsFriendEventFence
	}
	defer clear(policy.key[:])
	if policy.state["pending"] != nil || !windowsRelayMigrationPolicyMatches(policy.state["head"], proof.Head) ||
		!live() || !active.live() || !active.host.matchesPinnedProcess() || ctx.Err() != nil {
		return nil, errWindowsFriendEventFence
	}
	identity, err := localWindowsRelaySystem()
	if err != nil {
		return nil, errWindowsFriendEventFence
	}
	seed, err := windowsCommunityDisclosureReadIssuer(lease.control, identity)
	if err != nil {
		return nil, errWindowsFriendEventFence
	}
	defer clear(seed)
	return appendWindowsFriendEventFenceOutcome(response, proof, secret, seed, time.Now())
}

func appendWindowsFriendEventFenceOutcome(response []byte, proof windowsFriendEventFenceFrame,
	secret [32]byte, seed []byte, now time.Time) ([]byte, error) {
	if len(response) < 2 || len(response) > 4096 || rejectDuplicateJSON(response) != nil ||
		!windowsRelayMigrationExactObject(response, "version", "nonce", "challenge", "evidenceDigest", "mac") {
		return nil, errWindowsFriendEventFence
	}
	var receipt windowsFriendEventFenceLiveFinishReceipt
	if json.Unmarshal(response, &receipt) != nil || receipt.Version != 1 ||
		receipt.Nonce != proof.Nonce || receipt.Challenge != proof.Challenge ||
		receipt.EvidenceDigest != proof.EvidenceDigest || !windowsRelayLaunchHex(receipt.MAC, 64) ||
		secret == [32]byte{} {
		return nil, errWindowsFriendEventFence
	}
	fields, err := proof.fields(true)
	if err != nil {
		return nil, errWindowsFriendEventFence
	}
	insert := len(fields) - 7
	fields = append(fields[:insert:insert], append([]string{proof.Challenge}, fields[insert:]...)...)
	want, err := windowsRelayHostFrameMAC(secret,
		windowsFriendEventFenceLiveDomain+"finish-response-v1", fields)
	got, decodeErr := hex.DecodeString(receipt.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(want, got) {
		return nil, errWindowsFriendEventFence
	}
	outcome, err := signWindowsFriendEventFenceOutcome(proof, seed, now)
	if err != nil {
		return nil, errWindowsFriendEventFence
	}
	receipt.Outcome = &outcome
	encoded, err := json.Marshal(receipt)
	if err != nil || len(encoded) > 8192 {
		return nil, errWindowsFriendEventFence
	}
	return encoded, nil
}
