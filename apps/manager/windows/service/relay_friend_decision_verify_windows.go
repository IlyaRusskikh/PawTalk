//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

var errWindowsFriendDecisionVerify = errors.New("friend decision projection is unverified")

type windowsFriendDecisionVerifyReceipt struct {
	Schema      int                       `json:"schema"`
	Nonce       string                    `json:"nonce"`
	ClientNonce string                    `json:"clientNonce"`
	Head        windowsRelayAuthorityHead `json:"head"`
	Decision    windowsFriendDecisionHead `json:"decision"`
}

func decodeWindowsFriendDecisionVerifyReceipt(raw []byte, request windowsFriendDecisionObserveRequest,
	workerNonce string) (windowsFriendDecisionHead, error) {
	var denied windowsFriendDecisionHead
	if len(raw) < 2 || len(raw) > windowsRelayMigrationFrameLimit ||
		raw[len(raw)-1] != '\n' || rejectDuplicateJSON(raw[:len(raw)-1]) != nil ||
		!windowsRelayMigrationExactObject(raw[:len(raw)-1], "schema", "nonce", "clientNonce", "head", "decision") {
		return denied, errWindowsFriendDecisionVerify
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw[:len(raw)-1], &fields) != nil ||
		!windowsRelayMigrationExactObject(fields["head"], "revision", "operation", "digest") ||
		!windowsRelayMigrationExactObject(fields["decision"], "requesterId", "requestId",
			"friendRequestDigest", "recipientId", "currentDeviceId", "epoch",
			"headDigest", "phase", "pendingDigest", "ackDigest", "closedAtMs") {
		return denied, errWindowsFriendDecisionVerify
	}
	var receipt windowsFriendDecisionVerifyReceipt
	if json.Unmarshal(raw, &receipt) != nil || receipt.Schema != request.Version ||
		receipt.Nonce != workerNonce || receipt.ClientNonce != request.ClientNonce ||
		receipt.Head != request.Head || !receipt.Decision.valid() ||
		receipt.Decision.RequesterID != request.RequesterID ||
		receipt.Decision.RequestID != request.RequestID ||
		receipt.Decision.FriendRequestDigest != request.FriendRequestDigest {
		return denied, errWindowsFriendDecisionVerify
	}
	return receipt.Decision, nil
}

func (active *windowsRelayPinnedCommunitySession) verifyFriendDecisionSnapshot(ctx context.Context,
	request windowsFriendDecisionObserveRequest) (windowsFriendDecisionHead, error) {
	var denied windowsFriendDecisionHead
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
	nonce := hex.EncodeToString(nonceBytes[:])
	workerRequest, err := json.Marshal(struct {
		Scope               windowsCommunityDisclosureScope `json:"scope"`
		Head                windowsRelayAuthorityHead       `json:"head"`
		RequesterID         string                          `json:"requesterId"`
		RequestID           string                          `json:"requestId"`
		FriendRequestDigest string                          `json:"friendRequestDigest"`
		ClientNonce         string                          `json:"clientNonce"`
		Nonce               string                          `json:"nonce"`
	}{request.Scope, request.Head, request.RequesterID, request.RequestID,
		request.FriendRequestDigest, request.ClientNonce, nonce})
	if err != nil || len(workerRequest)+1 > 2048 {
		return denied, errWindowsFriendDecisionVerify
	}
	workerRequest = append(workerRequest, '\n')
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	argument, err := windowsFriendDecisionVerifyWorkerArgument(request.Version)
	if err != nil {
		return denied, err
	}
	command := exec.CommandContext(call, plan.serverImage, "serve", argument)
	command.Dir = plan.workDir
	command.Env = []string{"PAWTALK_DATA_DIR=" + plan.dataDir, "SystemRoot=" + os.Getenv("SystemRoot")}
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	response, err := exchangeWindowsRelayMigrationWorker(call, workerRequest, command)
	if err != nil || call.Err() != nil || !process.live() {
		return denied, errWindowsFriendDecisionVerify
	}
	return decodeWindowsFriendDecisionVerifyReceipt(response, request, nonce)
}

func windowsFriendDecisionVerifyWorkerArgument(version int) (string, error) {
	switch version {
	case 1:
		return "relay-friend-decision-verify", nil
	case 2:
		return "relay-friend-decision-verify-v6", nil
	case 3:
		return "relay-friend-decision-verify-v7", nil
	case 4:
		return "relay-friend-decision-verify-v8", nil
	default:
		return "", errWindowsFriendDecisionVerify
	}
}
