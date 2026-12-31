//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

var errWindowsCommunityDisclosureVerify = errors.New("Windows Community disclosure projection is unverified")

type windowsCommunityDisclosureScope struct {
	Project       string `json:"project"`
	ServerID      string `json:"serverId"`
	CutoverDigest string `json:"cutoverDigest"`
	RelayID       string `json:"relayId"`
	GenerationID  string `json:"generationId"`
}

type windowsCommunityDisclosureHead struct {
	Sequence        int64  `json:"sequence"`
	OperationID     string `json:"operationId"`
	AuthorityDigest string `json:"authorityDigest"`
}

type windowsCommunityDisclosureVerifyReceipt struct {
	Schema int                            `json:"schema"`
	Nonce  string                         `json:"nonce"`
	Head   windowsCommunityDisclosureHead `json:"head"`
}

func windowsCommunityDisclosureReceiptMatches(raw []byte, nonce string, head windowsCommunityDisclosureHead, legacy ...bool) bool {
	if len(raw) == 0 || len(raw) > 1024 || rejectDuplicateJSON(raw) != nil {
		return false
	}
	var receipt windowsCommunityDisclosureVerifyReceipt
	trimmed := bytes.TrimSpace(raw)
	wantSchema := 1
	if len(legacy) == 1 && legacy[0] {
		wantSchema = 2
	}
	if len(legacy) > 1 || json.Unmarshal(trimmed, &receipt) != nil || receipt.Schema != wantSchema || receipt.Nonce != nonce || receipt.Head != head {
		return false
	}
	canonical, err := json.Marshal(receipt)
	return err == nil && bytes.Equal(canonical, trimmed)
}

type windowsCommunityDisclosureBoundedOutput struct{ bytes.Buffer }

func (output *windowsCommunityDisclosureBoundedOutput) Write(value []byte) (int, error) {
	if output.Len()+len(value) > 1024 {
		return 0, errWindowsCommunityDisclosureVerify
	}
	return output.Buffer.Write(value)
}

// The pinned SCM process and installed plan are independently checked before
// and after a read-only worker. This primitive does not authorize public V38:
// a durable Host anchor and authenticated runtime are still required.
func (active *windowsRelayPinnedCommunitySession) verifyDisclosureProjection(ctx context.Context,
	scope windowsCommunityDisclosureScope, head windowsCommunityDisclosureHead, legacy ...bool) error {
	if active == nil || ctx.Err() != nil {
		return errWindowsCommunityDisclosureVerify
	}
	active.mu.RLock()
	defer active.mu.RUnlock()
	plan, process := active.plan, active.process
	if process == nil || process.image == nil || !process.live() ||
		scope.Project != plan.binding.Project || scope.RelayID != plan.binding.RelayID ||
		scope.GenerationID != plan.binding.Generation ||
		!windowsRelayLaunchHex(scope.ServerID, 32) || !windowsRelayLaunchHex(scope.CutoverDigest, 64) ||
		!windowsRelayLaunchHex(head.OperationID, 64) || !windowsRelayLaunchHex(head.AuthorityDigest, 64) ||
		head.Sequence < 1 || head.Sequence > 9007199254740991 ||
		!filepath.IsAbs(plan.serverImage) || !filepath.IsAbs(plan.dataDir) {
		return errWindowsCommunityDisclosureVerify
	}
	directories, err := pinWindowsRelayLaunchDirectories(plan.dataDir)
	if err != nil {
		return errWindowsCommunityDisclosureVerify
	}
	defer directories.close()
	var nonceBytes [32]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return errWindowsCommunityDisclosureVerify
	}
	nonce := hex.EncodeToString(nonceBytes[:])
	request, err := json.Marshal(struct {
		Scope windowsCommunityDisclosureScope `json:"scope"`
		Head  windowsCommunityDisclosureHead  `json:"head"`
		Nonce string                          `json:"nonce"`
	}{scope, head, nonce})
	if err != nil || len(request) > 2048 {
		return errWindowsCommunityDisclosureVerify
	}
	deadline, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if len(legacy) > 1 {
		return errWindowsCommunityDisclosureVerify
	}
	worker := "relay-community-disclosure-verify"
	if len(legacy) == 1 && legacy[0] {
		worker = "relay-community-disclosure-verify-legacy"
	}
	command := exec.CommandContext(deadline, plan.serverImage, "serve", worker)
	command.Dir = plan.workDir
	command.Env = []string{"PAWTALK_DATA_DIR=" + plan.dataDir, "SystemRoot=" + os.Getenv("SystemRoot")}
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	command.Stdin = bytes.NewReader(request)
	command.Stderr = io.Discard
	var output windowsCommunityDisclosureBoundedOutput
	command.Stdout = &output
	if command.Run() != nil || deadline.Err() != nil || !process.live() ||
		!windowsCommunityDisclosureReceiptMatches(output.Bytes(), nonce, head, legacy...) {
		return errWindowsCommunityDisclosureVerify
	}
	return nil
}

func windowsCommunityDisclosureVirginReceiptMatches(raw []byte, nonce string,
	scope windowsCommunityDisclosureScope) bool {
	if len(raw) == 0 || len(raw) > 1024 || rejectDuplicateJSON(raw) != nil {
		return false
	}
	var receipt struct {
		Schema int                             `json:"schema"`
		Nonce  string                          `json:"nonce"`
		Scope  windowsCommunityDisclosureScope `json:"scope"`
	}
	trimmed := bytes.TrimSpace(raw)
	if json.Unmarshal(trimmed, &receipt) != nil || receipt.Schema != 1 ||
		receipt.Nonce != nonce || receipt.Scope != scope {
		return false
	}
	canonical, err := json.Marshal(receipt)
	return err == nil && bytes.Equal(canonical, trimmed)
}

// Called only for an explicit operator arm. The installed read-only worker
// proves that the selected Community has no earlier disclosure authority
// head; a restored old database cannot re-arm an existing Host journal.
func (active *windowsRelayPinnedCommunitySession) verifyDisclosureVirginScope(ctx context.Context,
	scope windowsCommunityDisclosureScope) error {
	if active == nil || ctx.Err() != nil {
		return errWindowsCommunityDisclosureVerify
	}
	active.mu.RLock()
	defer active.mu.RUnlock()
	plan, process := active.plan, active.process
	if process == nil || process.image == nil || !process.live() ||
		scope.Project != plan.binding.Project || scope.RelayID != plan.binding.RelayID ||
		scope.GenerationID != plan.binding.Generation ||
		!windowsRelayLaunchHex(scope.ServerID, 32) || !windowsRelayLaunchHex(scope.CutoverDigest, 64) ||
		!filepath.IsAbs(plan.serverImage) || !filepath.IsAbs(plan.dataDir) {
		return errWindowsCommunityDisclosureVerify
	}
	directories, err := pinWindowsRelayLaunchDirectories(plan.dataDir)
	if err != nil {
		return errWindowsCommunityDisclosureVerify
	}
	defer directories.close()
	var nonceBytes [32]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return errWindowsCommunityDisclosureVerify
	}
	nonce := hex.EncodeToString(nonceBytes[:])
	request, err := json.Marshal(struct {
		Scope windowsCommunityDisclosureScope `json:"scope"`
		Nonce string                          `json:"nonce"`
	}{scope, nonce})
	if err != nil || len(request) > 1024 {
		return errWindowsCommunityDisclosureVerify
	}
	deadline, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	command := exec.CommandContext(deadline, plan.serverImage, "serve", "relay-community-disclosure-virgin")
	command.Dir = plan.workDir
	command.Env = []string{"PAWTALK_DATA_DIR=" + plan.dataDir, "SystemRoot=" + os.Getenv("SystemRoot")}
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	command.Stdin = bytes.NewReader(request)
	command.Stderr = io.Discard
	var output windowsCommunityDisclosureBoundedOutput
	command.Stdout = &output
	if command.Run() != nil || deadline.Err() != nil || !process.live() ||
		!windowsCommunityDisclosureVirginReceiptMatches(output.Bytes(), nonce, scope) {
		return errWindowsCommunityDisclosureVerify
	}
	return nil
}
