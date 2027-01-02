//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"time"

	"pawtalk/manager-host/relayfloor"
)

const windowsRelayV2BudgetLiveReadQualified = false
const windowsRelayV2BudgetLiveReadRequestDomain = "pawtalk-relay-v2-budget-live-read-request-v8"
const windowsRelayV2BudgetLiveReadResponseDomain = "pawtalk-relay-v2-budget-live-read-response-v8"

type windowsRelayV2BudgetLiveReadEnvelope struct {
	Operation string                          `json:"operation"`
	Request   windowsRelayV2BrokerStatusBegin `json:"request"`
}

type windowsRelayV2BudgetLiveReadReceipt struct {
	Version          int                       `json:"version"`
	Nonce            string                    `json:"nonce"`
	Head             windowsRelayAuthorityHead `json:"head"`
	Policy           map[string]any            `json:"policy"`
	PolicyDigest     string                    `json:"policyDigest"`
	MaxEnvelopeBytes string                    `json:"maxEnvelopeBytes"`
	PhysicalDigest   string                    `json:"physicalDigest"`
	MAC              string                    `json:"mac"`
}

func decodeWindowsRelayV2BudgetLiveRead(raw []byte, binding windowsRelayWorkerBinding,
	secret [32]byte, now int64) (windowsRelayV2BrokerStatusBegin, error) {
	var denied windowsRelayV2BrokerStatusBegin
	if len(raw) == 0 || len(raw) > windowsRelayFrameLimit || secret == [32]byte{} ||
		rejectDuplicateJSON(raw) != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	var envelope windowsRelayV2BudgetLiveReadEnvelope
	if json.Unmarshal(raw, &envelope) != nil ||
		envelope.Operation != "relay-v2-budget-live-read-v8" ||
		envelope.Request.Version != 1 || envelope.Request.Binding != binding ||
		!envelope.Request.Head.valid() || !windowsRelayLaunchHex(envelope.Request.Nonce, 64) ||
		!windowsRelayLaunchHex(envelope.Request.MAC, 64) ||
		envelope.Request.IssuedAtMS <= 0 || envelope.Request.IssuedAtMS > now ||
		now >= envelope.Request.ExpiresAtMS || envelope.Request.ExpiresAtMS > 1<<53-1 ||
		envelope.Request.ExpiresAtMS-envelope.Request.IssuedAtMS > 5000 {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(canonical, raw) {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	want, err := windowsRelayHostFrameMAC(secret, windowsRelayV2BudgetLiveReadRequestDomain,
		envelope.Request.fields())
	actual, _ := hex.DecodeString(envelope.Request.MAC)
	if err != nil || !hmac.Equal(actual, want) {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	return envelope.Request, nil
}

func (owner *windowsRelayResidentOwner) handleWindowsRelayV2BudgetLiveRead(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, raw []byte, live func() bool) ([]byte, error) {
	if !windowsRelayV2BudgetLiveReadQualified || !windowsRelayF7LeaseMarkerStartupQualified ||
		owner == nil || active == nil || active.session == nil || active.host == nil ||
		ctx == nil || ctx.Err() != nil || live == nil || !live() || !active.live() ||
		!active.host.matchesPinnedProcess() || owner.communityCurrent.Load() != active {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	active.session.mu.Lock()
	issued, binding, secret := active.session.issued, active.session.binding, active.session.secret
	active.session.mu.Unlock()
	if !issued {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	request, err := decodeWindowsRelayV2BudgetLiveRead(raw, binding, secret, time.Now().UnixMilli())
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	defer lease.close()
	dir, err := openWindowsRelayFloorDirectoryReadOnly(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	defer dir.close()
	snapshot, err := dir.readHostVerifiedSnapshot(owner.root)
	floor, decodeErr := relayfloor.Decode(snapshot.raw)
	if err != nil || decodeErr != nil || snapshot.state != windowsRelayFloorClean ||
		floor.Schema != 2 || floor.MinimumProtocol != 8 || floor.Project != binding.Project ||
		floor.Authority.RelayID != binding.RelayID ||
		floor.Authority.Generation != binding.Generation ||
		floor.Authority.Committed != windowsRelayMigrationFloorHead(request.Head) ||
		floor.Authority.Pending != nil || floor.Authority.Quarantined != nil ||
		floor.Authority.Reset != nil || floor.Authority.GenesisAvailable != nil ||
		verifyWindowsRelayProtocolMigrationEvidenceHeld(lease, dir, owner.root, snapshot, floor) != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	key, err := readWindowsRelayFloorHostKey(dir, owner.root)
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	defer clear(key[:])
	v2, v2Err := readWindowsRelayV2BudgetMarkerHeld(lease, key)
	checkpoint, checkpointErr := readWindowsRelayV2BrokerCheckpointHeld(lease, key)
	f8, f8Err := readWindowsRelayProtocolMigrationMarkerHeld(lease,
		windowsRelayF7LeaseMarkerMigration, key)
	if v2Err != nil || checkpointErr != nil || f8Err != nil || v2 == nil ||
		checkpoint == nil || f8 == nil || !windowsRelayV2BudgetCurrentGenerationEvidence(
		snapshot, floor, v2, checkpoint) ||
		!windowsRelayMigrationEvidenceInLineage(snapshot, *f8) ||
		f8.Predecessor != v2.Successor || f8.Successor != request.Head ||
		checkpoint.ImageSHA256 != hex.EncodeToString(active.plan.imageSHA256[:]) {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	identity, err := localWindowsRelaySystem()
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	journal, err := openWindowsRelayCapacityPolicyJournal(lease.control, identity)
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	defer clear(journal.key[:])
	approvalRaw, err := readWindowsRelayV2BudgetApprovalHeld(lease)
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	approved, err := verifyWindowsRelayV2BudgetApproval(approvalRaw,
		binding.RelayID, binding.Generation, v2.Predecessor, journal.key)
	policy, ok := approved["policy"].(map[string]any)
	if err != nil || !ok || windowsRelayCapacityRecordString(approved, "splitDigest") != checkpoint.SplitDigest ||
		windowsRelayCapacityRecordString(approved, "approvalDigest") != checkpoint.ApprovalDigest ||
		windowsRelayCapacityRecordString(approved, "operationID") != v2.Successor.Operation {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	deny, err := readWindowsRelayDenyPolicyDocument(lease, binding.Project, binding.RelayID, binding.Generation)
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	defer clear(deny.key[:])
	if deny.state["pending"] != nil || !windowsRelayMigrationPolicyMatches(deny.state["head"], request.Head) ||
		!live() || !active.live() || !active.host.matchesPinnedProcess() || ctx.Err() != nil ||
		time.Now().UnixMilli() >= request.ExpiresAtMS {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	result := windowsRelayV2BudgetLiveReadReceipt{Version: 1, Nonce: request.Nonce,
		Head: request.Head, Policy: policy, PolicyDigest: checkpoint.SplitDigest,
		MaxEnvelopeBytes: checkpoint.MaxEnvelope, PhysicalDigest: checkpoint.PhysicalDigest}
	fields := append(request.fields(), result.PolicyDigest, result.MaxEnvelopeBytes, result.PhysicalDigest)
	mac, err := windowsRelayHostFrameMAC(secret, windowsRelayV2BudgetLiveReadResponseDomain, fields)
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	result.MAC = hex.EncodeToString(mac)
	encoded, err := json.Marshal(result)
	if err != nil || len(encoded) > windowsRelayFrameLimit || !live() || ctx.Err() != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	return encoded, nil
}
