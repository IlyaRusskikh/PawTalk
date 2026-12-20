//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/windows"
	"pawtalk/manager-host/relayfloor"
)

var errWindowsRelayCapacityQuiesce = errors.New("Windows Relay capacity cutover quiesce was rejected")

const windowsRelayCapacityQuiesceRequestDomain = "pawtalk/relay-capacity/quiesce-request/v1"
const windowsRelayCapacityQuiesceResponseDomain = "pawtalk/relay-capacity/quiesce-response/v1"

type windowsRelayCapacityQuiesceRequest struct {
	Project           string `json:"project"`
	RelayID           string `json:"relayId"`
	Generation        string `json:"generation"`
	RuntimeID         string `json:"runtimeId"`
	RuntimeInstanceID string `json:"runtimeInstanceID"`
	IntentDigest      string `json:"intentDigest"`
	OperationID       string `json:"operationID"`
	Nonce             string `json:"nonce"`
	FRevision         string `json:"fRevision"`
	FOperation        string `json:"fOperation"`
	FDigest           string `json:"fDigest"`
	PolicyDigest      string `json:"policyDigest"`
	IssuedAtMS        string `json:"issuedAtMs"`
	ExpiresAtMS       string `json:"expiresAtMs"`
	MAC               string `json:"mac"`
}

func (request windowsRelayCapacityQuiesceRequest) fields() []string {
	return []string{request.Project, request.RelayID, request.Generation, request.RuntimeID,
		request.RuntimeInstanceID, request.IntentDigest, request.OperationID, request.Nonce,
		request.FRevision, request.FOperation, request.FDigest, request.PolicyDigest,
		request.IssuedAtMS, request.ExpiresAtMS}
}

func verifyWindowsRelayCapacityQuiesceRequest(wire []byte, binding windowsRelayWorkerBinding,
	runtimeID string, secret [32]byte, nowMS int64) (windowsRelayCapacityQuiesceRequest, error) {
	var denied windowsRelayCapacityQuiesceRequest
	if secret == [32]byte{} || len(wire) == 0 || len(wire) > windowsRelayFrameLimit ||
		rejectDuplicateJSON(wire) != nil {
		return denied, errWindowsRelayCapacityQuiesce
	}
	envelope, err := windowsRelayPlanJSONObject(wire)
	if err != nil || len(envelope) != 2 || string(envelope["operation"]) != `"capacity-quiesce"` {
		return denied, errWindowsRelayCapacityQuiesce
	}
	requestFields, err := windowsRelayPlanJSONObject(envelope["request"])
	if err != nil || len(requestFields) != 15 || json.Unmarshal(envelope["request"], &denied) != nil {
		return windowsRelayCapacityQuiesceRequest{}, errWindowsRelayCapacityQuiesce
	}
	canonical, _ := json.Marshal(struct {
		Operation string                             `json:"operation"`
		Request   windowsRelayCapacityQuiesceRequest `json:"request"`
	}{"capacity-quiesce", denied})
	issued, errIssued := strconv.ParseInt(denied.IssuedAtMS, 10, 64)
	expires, errExpires := strconv.ParseInt(denied.ExpiresAtMS, 10, 64)
	if !bytes.Equal(wire, canonical) || denied.Project != binding.Project ||
		denied.RelayID != binding.RelayID || denied.Generation != binding.Generation ||
		denied.RuntimeID != binding.RuntimeID || denied.RuntimeInstanceID != runtimeID ||
		!windowsRelayLaunchHex(denied.IntentDigest, 64) || !windowsRelayLaunchHex(denied.OperationID, 64) ||
		!windowsRelayLaunchHex(denied.Nonce, 64) || !validWindowsRelayCapacityDecimal(denied.FRevision) ||
		!windowsRelayLaunchHex(denied.FOperation, 64) || !windowsRelayLaunchHex(denied.FDigest, 64) ||
		(denied.PolicyDigest != "" && !windowsRelayLaunchHex(denied.PolicyDigest, 64)) ||
		!windowsRelayLaunchHex(denied.MAC, 64) || errIssued != nil || errExpires != nil ||
		!validWindowsRelayCapacityDecimal(denied.IssuedAtMS) ||
		!validWindowsRelayCapacityDecimal(denied.ExpiresAtMS) ||
		issued <= 0 || expires <= issued || expires-issued > 5000 || nowMS < issued || nowMS >= expires {
		return windowsRelayCapacityQuiesceRequest{}, errWindowsRelayCapacityQuiesce
	}
	mac, err := windowsRelayHostFrameMAC(secret, windowsRelayCapacityQuiesceRequestDomain, denied.fields())
	provided, decodeErr := hex.DecodeString(denied.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(mac, provided) {
		return windowsRelayCapacityQuiesceRequest{}, errWindowsRelayCapacityQuiesce
	}
	return denied, nil
}

// This route runs only on the pinned legacy ordinary session. The Server
// retains relayEffectFence until process shutdown after this response. A lost
// response remains a durable cutover attempt and cannot be replayed as virgin.
func (owner *windowsRelayResidentOwner) handleLegacyCapacityQuiesce(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, wire []byte, live func() bool) ([]byte, error) {
	if owner == nil {
		return nil, errWindowsRelayCapacityQuiesce
	}
	owner.capacityQuiesceStage.Store(1)
	if active == nil || ctx == nil || ctx.Err() != nil || live == nil || !live() ||
		owner.communityCurrent.Load() != active || !active.live() || active.plan.native {
		return nil, errWindowsRelayCapacityQuiesce
	}
	owner.capacityQuiesceStage.Store(2)
	session := active.session
	session.mu.Lock()
	defer session.mu.Unlock()
	if !session.issued || session.secret == [32]byte{} || ctx.Err() != nil || !live() {
		return nil, errWindowsRelayCapacityQuiesce
	}
	owner.capacityQuiesceStage.Store(3)
	request, err := verifyWindowsRelayCapacityQuiesceRequest(wire, session.binding,
		session.runtimeID, session.secret, time.Now().UnixMilli())
	if err != nil {
		return nil, err
	}
	// Once an exact pinned Server sends an authenticated quiesce request it may
	// retain its effect fence until exit. Retire that Server even if a later
	// protected F or policy check rejects the requested cutover.
	active.markCutoverAttempt()
	owner.capacityQuiesceStage.Store(4)
	proof := active.operatorProof.Load()
	if proof == nil || request.IntentDigest != proof.intentDigest ||
		request.OperationID != proof.operationID || request.FRevision != proof.f.revision ||
		request.FOperation != proof.f.operation || request.FDigest != proof.f.digest ||
		request.PolicyDigest != proof.policyDigest || !windowsRelayCapacitySameInstalledPlan(active.plan, proof.plan) {
		return nil, errWindowsRelayCapacityQuiesce
	}
	owner.capacityQuiesceStage.Store(5)
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsRelayCapacityQuiesce
	}
	defer lease.close()
	owner.capacityQuiesceStage.Store(6)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, errWindowsRelayCapacityQuiesce
	}
	owner.capacityQuiesceStage.Store(7)
	record, err := readWindowsRelayCapacityOperatorIntent(lease.control, user.User.Sid)
	if err != nil || record.RecordDigest != request.IntentDigest ||
		record.ServerArtifactSHA256 != windowsRelayInstalledArtifactDigest(proof.plan.imageSHA256) ||
		record.Activation.Project != request.Project || record.Activation.RelayID != request.RelayID ||
		record.Activation.Generation != request.Generation ||
		record.Activation.RuntimeID != request.RuntimeInstanceID ||
		record.Activation.OperationID != request.OperationID ||
		record.Activation.FRevision != request.FRevision ||
		record.Activation.FOperation != request.FOperation || record.Activation.FDigest != request.FDigest {
		return nil, errWindowsRelayCapacityQuiesce
	}
	owner.capacityQuiesceStage.Store(8)
	if err := verifyWindowsRelayCapacityLegacyFloorHeldWithStage(lease, owner.root, proof.plan,
		proof.f, proof.policyDigest, owner.capacityQuiesceStage.Store); err != nil {
		return nil, errWindowsRelayCapacityQuiesce
	}
	owner.capacityQuiesceStage.Store(9)
	if time.Now().UnixMilli() >= mustWindowsRelayCapacityExpires(request.ExpiresAtMS) ||
		!live() || ctx.Err() != nil {
		return nil, errWindowsRelayCapacityQuiesce
	}
	owner.capacityQuiesceStage.Store(10)
	commitDeadline := time.Now().Add(30 * time.Second)
	lineageOperation, ok := windowsRelayCapacityLineageOperation(record.Activation.OperationID)
	if !ok {
		return nil, errWindowsRelayCapacityQuiesce
	}
	owner.capacityQuiesceStage.Store(11)
	dir, err := openWindowsRelayFloorDirectoryExistingProtected(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return nil, errWindowsRelayCapacityQuiesce
	}
	defer dir.close()
	owner.capacityQuiesceStage.Store(12)
	owner.capacityMarkerStage.Store(0)
	verifiedLive := func(raw []byte) bool {
		owner.capacityMarkerStage.Store(320)
		rawDigest := sha256.Sum256(raw)
		if !active.live() ||
			owner.communityCurrent.Load() != active || active.operatorProof.Load() != proof ||
			!time.Now().Before(commitDeadline) ||
			hex.EncodeToString(rawDigest[:]) != proof.plan.floorSHA256 {
			return false
		}
		owner.capacityMarkerStage.Store(321)
		floor, err := relayfloor.Decode(raw)
		if err != nil || floor.Project != request.Project || floor.Authority.RelayID != request.RelayID ||
			floor.Authority.Generation != request.Generation || floor.Authority.Pending != nil ||
			floor.Authority.GenesisAvailable != nil ||
			floor.Authority.Quarantined != nil || floor.Authority.Reset != nil ||
			floor.Authority.Committed.Operation != request.FOperation ||
			floor.Authority.Committed.Digest != request.FDigest ||
			strconv.FormatUint(floor.Authority.Committed.Revision, 10) != request.FRevision {
			return false
		}
		owner.capacityMarkerStage.Store(322)
		if (floor.MinimumProtocol == 3) != (request.PolicyDigest != "") ||
			(floor.MinimumProtocol != 2 && floor.MinimumProtocol != 3) {
			return false
		}
		owner.capacityMarkerStage.Store(323)
		if request.PolicyDigest != "" && verifyWindowsRelayCapacityDenyPolicyHeld(lease,
			request.Project, request.RelayID, request.Generation, proof.f, request.PolicyDigest) != nil {
			return false
		}
		owner.capacityMarkerStage.Store(324)
		return true
	}
	// A torn marker is already a negative legacy-writer fence. Stop the old
	// SCM process even if later key or acknowledgement work fails.
	defer func() {
		if _, err := os.Lstat(filepath.Join(lease.control, windowsRelayHostCutoverFilename)); !errors.Is(err, os.ErrNotExist) {
			active.markCutoverCommitted()
		}
	}()
	if err := dir.prepareHostCutoverIntentForOwnerWithStage(user.User.Sid, lineageOperation,
		verifiedLive, owner.capacityMarkerStage.Store); err != nil {
		return nil, errWindowsRelayCapacityQuiesce
	}
	owner.capacityQuiesceStage.Store(13)
	if err := dir.provisionHostKeyForOwnerWithStage(user.User.Sid, lineageOperation,
		verifiedLive, owner.capacityQuiesceStage.Store); err != nil {
		return nil, errWindowsRelayCapacityQuiesce
	}
	owner.capacityQuiesceStage.Store(14)
	fields := append(request.fields(), "QUIESCED")
	mac, err := windowsRelayHostFrameMAC(session.secret, windowsRelayCapacityQuiesceResponseDomain, fields)
	if err != nil || !live() || ctx.Err() != nil {
		return nil, errWindowsRelayCapacityQuiesce
	}
	return json.Marshal(struct {
		Operation    string `json:"operation"`
		Nonce        string `json:"nonce"`
		IntentDigest string `json:"intentDigest"`
		MAC          string `json:"mac"`
	}{"capacity-quiesced", request.Nonce, request.IntentDigest, hex.EncodeToString(mac)})
}

func mustWindowsRelayCapacityExpires(raw string) int64 {
	value, _ := strconv.ParseInt(raw, 10, 64)
	return value
}
