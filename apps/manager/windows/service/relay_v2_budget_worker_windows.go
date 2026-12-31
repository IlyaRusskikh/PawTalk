//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

type windowsRelayV2BudgetOutput struct{ bytes.Buffer }

func (output *windowsRelayV2BudgetOutput) Write(value []byte) (int, error) {
	if output.Len()+len(value) > windowsRelayV2BudgetFrameLimit {
		return 0, errWindowsRelayV2BudgetPolicy
	}
	return output.Buffer.Write(value)
}

// Caller retains the stopped SCM fence, pinned image/data handles, a verified
// Host v5 approval and the exact F6/F7 Host phase. The worker has no Host key.
func runWindowsRelayStoppedV2BudgetWorker(ctx context.Context, plan windowsRelayQualifiedInstalledPlan,
	pins *windowsRelayInstalledStartPins, verifyStopped func() error,
	commit bool, head windowsRelayAuthorityHead, successor *windowsRelayAuthorityHead,
	operation string, policy map[string]any) (windowsRelayAuthorityHead, error) {
	var denied windowsRelayAuthorityHead
	if ctx == nil || ctx.Err() != nil || verifyStopped == nil || verifyStopped() != nil ||
		pins == nil || pins.server == nil || pins.server.Fd() == 0 || pins.installed == nil ||
		pins.ownerFile == nil || len(pins.volume) == 0 || plan.serverImage == "" || plan.dataDir == "" ||
		!strings.EqualFold(pins.server.Name(), plan.serverImage) ||
		!strings.EqualFold(pins.ownerFile.Name(), plan.dataDir+".owner") ||
		!strings.EqualFold(pins.installed.Name(), filepath.Join(plan.root, "var", "lib", "pawtalk-manager", "installed.json")) ||
		commit != (successor != nil) {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	var nonce, secret [32]byte
	var runtimeID [16]byte
	if _, err := rand.Read(runtimeID[:]); err != nil || runtimeID == [16]byte{} {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	plan.binding.RuntimeID = hex.EncodeToString(runtimeID[:])
	if _, err := rand.Read(nonce[:]); err != nil || nonce == [32]byte{} {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	if _, err := rand.Read(secret[:]); err != nil || secret == [32]byte{} {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	defer clear(secret[:])
	request, err := makeWindowsRelayV2BudgetWorkerRequest(plan.binding, head, operation,
		hex.EncodeToString(nonce[:]), policy, successor, secret)
	if err != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	argument := "relay-v2-budget-plan-worker"
	if commit {
		argument = "relay-v2-budget-commit-worker"
	}
	call, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	command := exec.CommandContext(call, plan.serverImage, "serve", argument)
	command.Dir = plan.workDir
	command.Env = []string{"PAWTALK_DATA_DIR=" + plan.dataDir, "SystemRoot=" + os.Getenv("SystemRoot")}
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	command.Stdin = bytes.NewReader(request)
	command.Stderr = io.Discard
	var output windowsRelayV2BudgetOutput
	command.Stdout = &output
	if command.Run() != nil || call.Err() != nil || verifyStopped() != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	return verifyWindowsRelayV2BudgetWorkerResponse(request, output.Bytes(), secret, commit)
}
