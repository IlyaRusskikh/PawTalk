//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

type windowsFriendDecisionHolderVerifyReceipt struct {
	Schema        int                              `json:"schema"`
	Nonce         string                           `json:"nonce"`
	ClientNonce   string                           `json:"clientNonce"`
	Head          windowsRelayAuthorityHead        `json:"head"`
	Decision      windowsFriendDecisionHead        `json:"decision"`
	Holder        windowsFriendDecisionLeaseHolder `json:"holder"`
	AudienceCount int                              `json:"audienceCount"`
	ExpiresAtMS   int64                            `json:"expiresAtMs"`
}

func decodeWindowsFriendDecisionHolderVerifyReceipt(raw []byte,
	request windowsFriendDecisionHolderLeaseRequest, workerNonce string,
	nowMS int64) (windowsFriendDecisionHolderVerifyReceipt, error) {
	var denied windowsFriendDecisionHolderVerifyReceipt
	if len(raw) < 2 || len(raw) > 4096 || raw[len(raw)-1] != '\n' ||
		rejectDuplicateJSON(raw[:len(raw)-1]) != nil ||
		!windowsRelayMigrationExactObject(raw[:len(raw)-1], "schema", "nonce", "clientNonce",
			"head", "decision", "holder", "audienceCount", "expiresAtMs") {
		return denied, errWindowsFriendDecisionVerify
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw[:len(raw)-1], &fields) != nil ||
		!windowsRelayMigrationExactObject(fields["head"], "revision", "operation", "digest") ||
		!windowsRelayMigrationExactObject(fields["decision"], "requesterId", "requestId",
			"friendRequestDigest", "recipientId", "currentDeviceId", "epoch",
			"headDigest", "phase", "pendingDigest", "ackDigest", "closedAtMs") ||
		!windowsRelayMigrationExactObject(fields["holder"], "deviceId", "deviceKey",
			"rosterHead", "signalPublicKey", "grantCommitment") {
		return denied, errWindowsFriendDecisionVerify
	}
	var receipt windowsFriendDecisionHolderVerifyReceipt
	if json.Unmarshal(raw, &receipt) != nil || receipt.Schema != 1 ||
		receipt.Nonce != workerNonce || receipt.ClientNonce != request.ClientNonce ||
		receipt.Head != request.Head || !receipt.Decision.valid() || receipt.Decision.Phase != "ACTIVE" ||
		receipt.Decision.RequesterID != request.RequesterID ||
		receipt.Decision.RequestID != request.RequestID ||
		receipt.Decision.FriendRequestDigest != request.FriendRequestDigest ||
		receipt.Holder.DeviceID != request.HolderDeviceID ||
		receipt.AudienceCount < 1 || receipt.AudienceCount > 17 ||
		!windowsRelayLaunchHex(receipt.Holder.RosterHead, 64) ||
		!windowsRelayLaunchHex(receipt.Holder.GrantCommitment, 64) ||
		receipt.ExpiresAtMS <= nowMS || receipt.ExpiresAtMS > 1<<53-1 {
		return denied, errWindowsFriendDecisionVerify
	}
	device, err := base64.RawURLEncoding.Strict().DecodeString(receipt.Holder.DeviceKey)
	if err != nil || len(device) != 32 || base64.RawURLEncoding.EncodeToString(device) != receipt.Holder.DeviceKey {
		return denied, errWindowsFriendDecisionVerify
	}
	digest := sha256.Sum256(device)
	if hex.EncodeToString(digest[:]) != receipt.Holder.DeviceID {
		return denied, errWindowsFriendDecisionVerify
	}
	signal, err := base64.RawURLEncoding.Strict().DecodeString(receipt.Holder.SignalPublicKey)
	if err != nil || len(signal) != 33 || signal[0] != 5 ||
		base64.RawURLEncoding.EncodeToString(signal) != receipt.Holder.SignalPublicKey {
		return denied, errWindowsFriendDecisionVerify
	}
	return receipt, nil
}

// The pinned installed Server verifies the exact signed chain and current
// grants in its read-only DB. This result is still not a capability or lease.
func (active *windowsRelayPinnedCommunitySession) verifyFriendDecisionHolderSnapshot(ctx context.Context,
	request windowsFriendDecisionHolderLeaseRequest, nowMS int64) (windowsFriendDecisionHolderVerifyReceipt, error) {
	var denied windowsFriendDecisionHolderVerifyReceipt
	if active == nil || ctx == nil || ctx.Err() != nil {
		return denied, errWindowsFriendDecisionVerify
	}
	active.mu.RLock()
	defer active.mu.RUnlock()
	plan, process := active.plan, active.process
	if process == nil || process.image == nil || !process.live() ||
		request.Scope.Project != plan.binding.Project || request.Scope.RelayID != plan.binding.RelayID ||
		request.Scope.GenerationID != plan.binding.Generation ||
		!filepath.IsAbs(plan.serverImage) || !filepath.IsAbs(plan.dataDir) {
		return denied, errWindowsFriendDecisionVerify
	}
	directories, err := pinWindowsRelayLaunchDirectories(plan.dataDir)
	if err != nil {
		return denied, errWindowsFriendDecisionVerify
	}
	defer directories.close()
	var nonceBytes [32]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil || nonceBytes == [32]byte{} {
		return denied, errWindowsFriendDecisionVerify
	}
	genesis, err := base64.RawURLEncoding.Strict().DecodeString(request.GenesisBytes)
	if err != nil || len(genesis) < 2 || len(genesis) > 2048 {
		return denied, errWindowsFriendDecisionVerify
	}
	workerNonce := hex.EncodeToString(nonceBytes[:])
	workerRequest, err := json.Marshal(struct {
		Scope               windowsCommunityDisclosureScope `json:"scope"`
		Head                windowsRelayAuthorityHead       `json:"head"`
		RequesterID         string                          `json:"requesterId"`
		RequestID           string                          `json:"requestId"`
		FriendRequestDigest string                          `json:"friendRequestDigest"`
		Genesis             json.RawMessage                 `json:"genesis"`
		HolderDeviceID      string                          `json:"holderDeviceId"`
		ClientNonce         string                          `json:"clientNonce"`
		Nonce               string                          `json:"nonce"`
	}{request.Scope, request.Head, request.RequesterID, request.RequestID,
		request.FriendRequestDigest, genesis, request.HolderDeviceID, request.ClientNonce, workerNonce})
	if err != nil || len(workerRequest)+1 > 4096 {
		return denied, errWindowsFriendDecisionVerify
	}
	workerRequest = append(workerRequest, '\n')
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	command := exec.CommandContext(call, plan.serverImage, "serve", "relay-friend-decision-holder-verify-v7")
	command.Dir = plan.workDir
	command.Env = []string{"PAWTALK_DATA_DIR=" + plan.dataDir, "SystemRoot=" + os.Getenv("SystemRoot")}
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	response, err := exchangeWindowsRelayMigrationWorker(call, workerRequest, command)
	if err != nil || call.Err() != nil || !process.live() {
		return denied, errWindowsFriendDecisionVerify
	}
	return decodeWindowsFriendDecisionHolderVerifyReceipt(response, request, workerNonce, nowMS)
}
