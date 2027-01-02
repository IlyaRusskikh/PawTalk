//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

var errWindowsRelayProtocolMigrationWorker = errors.New("stopped Windows Relay migration worker was rejected")

type windowsRelayMigrationBoundedOutput struct{ bytes.Buffer }

func (output *windowsRelayMigrationBoundedOutput) Write(value []byte) (int, error) {
	if output.Len()+len(value) > windowsRelayMigrationFrameLimit {
		return 0, errWindowsRelayProtocolMigrationWorker
	}
	return output.Buffer.Write(value)
}

// The worker is an independently authenticated observation. Its exit status
// and stdout alone cannot authorize a Host transition. The caller must retain
// the stopped SCM fence, exact image/data pins, and durable migration intent.
func exchangeWindowsRelayMigrationWorker(ctx context.Context, request []byte,
	command *exec.Cmd) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || command == nil || len(request) < 2 ||
		len(request) > windowsRelayMigrationFrameLimit || request[len(request)-1] != '\n' {
		return nil, errWindowsRelayProtocolMigrationWorker
	}
	command.Stdin = bytes.NewReader(request)
	command.Stderr = io.Discard
	var output windowsRelayMigrationBoundedOutput
	command.Stdout = &output
	if err := command.Run(); err != nil || ctx.Err() != nil {
		return nil, errWindowsRelayProtocolMigrationWorker
	}
	response := output.Bytes()
	if len(response) < 2 || len(response) > windowsRelayMigrationFrameLimit ||
		response[len(response)-1] != '\n' {
		return nil, errWindowsRelayProtocolMigrationWorker
	}
	return bytes.Clone(response), nil
}

func windowsRelayMigrationWorkerArgument(kind windowsRelayMigrationKind, commit bool) (string, bool) {
	switch kind {
	case windowsRelayPreacceptMigration:
		if commit {
			return "relay-preaccept-commit-worker", true
		}
		return "relay-preaccept-plan-worker", true
	case windowsRelayDecisionMigration:
		if commit {
			return "relay-decision-commit-worker", true
		}
		return "relay-decision-plan-worker", true
	case windowsRelaySuccessorPrekeyMigration:
		if commit {
			return "relay-successor-prekey-commit-worker", true
		}
		return "relay-successor-prekey-plan-worker", true
	case windowsRelayF7LeaseMarkerMigration:
		if commit {
			return "relay-f7-lease-marker-commit-worker", true
		}
		return "relay-f7-lease-marker-plan-worker", true
	default:
		return "", false
	}
}

func runWindowsRelayStoppedMigrationWorker(ctx context.Context, plan windowsRelayQualifiedInstalledPlan,
	pins *windowsRelayInstalledStartPins, verifyStopped func() error, kind windowsRelayMigrationKind,
	commit bool, head windowsRelayAuthorityHead, successor *windowsRelayAuthorityHead,
	operation string) (windowsRelayAuthorityHead, error) {
	var zero windowsRelayAuthorityHead
	argument, ok := windowsRelayMigrationWorkerArgument(kind, commit)
	if !ok || ctx == nil || ctx.Err() != nil || verifyStopped == nil ||
		pins == nil || pins.server == nil || pins.server.Fd() == 0 || pins.installed == nil ||
		pins.ownerFile == nil || len(pins.volume) == 0 || plan.serverImage == "" || plan.dataDir == "" ||
		!strings.EqualFold(pins.server.Name(), plan.serverImage) ||
		!strings.EqualFold(pins.ownerFile.Name(), plan.dataDir+".owner") ||
		!strings.EqualFold(pins.installed.Name(), filepath.Join(plan.root, "var", "lib", "pawtalk-manager", "installed.json")) ||
		plan.binding.Project == "" || verifyStopped() != nil {
		return zero, errWindowsRelayProtocolMigrationWorker
	}
	var nonce, secret [32]byte
	var runtimeID [16]byte
	if _, err := rand.Read(runtimeID[:]); err != nil || runtimeID == [16]byte{} {
		return zero, errWindowsRelayProtocolMigrationWorker
	}
	plan.binding.RuntimeID = hex.EncodeToString(runtimeID[:])
	if _, err := rand.Read(nonce[:]); err != nil || nonce == [32]byte{} {
		return zero, errWindowsRelayProtocolMigrationWorker
	}
	if _, err := rand.Read(secret[:]); err != nil || secret == [32]byte{} {
		return zero, errWindowsRelayProtocolMigrationWorker
	}
	defer clear(secret[:])
	request, err := makeWindowsRelayMigrationWorkerRequest(kind, commit, plan.binding,
		head, successor, operation, hex.EncodeToString(nonce[:]), secret)
	if err != nil {
		return zero, errWindowsRelayProtocolMigrationWorker
	}
	call, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	command := exec.CommandContext(call, plan.serverImage, "serve", argument)
	command.Dir = plan.workDir
	command.Env = []string{"PAWTALK_DATA_DIR=" + plan.dataDir, "SystemRoot=" + os.Getenv("SystemRoot")}
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	response, err := exchangeWindowsRelayMigrationWorker(call, request, command)
	if err != nil || verifyStopped() != nil || call.Err() != nil {
		return zero, errWindowsRelayProtocolMigrationWorker
	}
	result, err := verifyWindowsRelayMigrationWorkerResponse(kind, commit, request, response, secret)
	if err != nil {
		return zero, errWindowsRelayProtocolMigrationWorker
	}
	return result, nil
}

func runWindowsRelayStoppedMigrationVerifyHead(ctx context.Context,
	plan windowsRelayQualifiedInstalledPlan, pins *windowsRelayInstalledStartPins,
	verifyStopped func() error, kind windowsRelayMigrationKind,
	head windowsRelayAuthorityHead) error {
	argument := ""
	switch kind {
	case windowsRelayPreacceptMigration:
		argument = "relay-preaccept-verify-head-worker"
	case windowsRelayDecisionMigration:
		argument = "relay-decision-verify-head-worker"
	case windowsRelaySuccessorPrekeyMigration:
		argument = "relay-successor-prekey-verify-head-worker"
	case windowsRelayV2BudgetMigration:
		argument = "relay-v2-budget-verify-head-worker"
	case windowsRelayF7LeaseMarkerMigration:
		argument = "relay-f7-lease-marker-verify-head-worker"
	default:
		return errWindowsRelayProtocolMigrationWorker
	}
	if ctx == nil || ctx.Err() != nil || verifyStopped == nil || pins == nil ||
		pins.server == nil || pins.installed == nil || pins.ownerFile == nil ||
		len(pins.volume) == 0 || !strings.EqualFold(pins.server.Name(), plan.serverImage) ||
		!strings.EqualFold(pins.ownerFile.Name(), plan.dataDir+".owner") ||
		!strings.EqualFold(pins.installed.Name(), filepath.Join(plan.root, "var", "lib", "pawtalk-manager", "installed.json")) ||
		verifyStopped() != nil || !head.valid() {
		return errWindowsRelayProtocolMigrationWorker
	}
	var nonce, secret [32]byte
	var runtimeID [16]byte
	if _, err := rand.Read(runtimeID[:]); err != nil || runtimeID == [16]byte{} {
		return errWindowsRelayProtocolMigrationWorker
	}
	plan.binding.RuntimeID = hex.EncodeToString(runtimeID[:])
	if _, err := rand.Read(nonce[:]); err != nil || nonce == [32]byte{} {
		return errWindowsRelayProtocolMigrationWorker
	}
	if _, err := rand.Read(secret[:]); err != nil || secret == [32]byte{} {
		return errWindowsRelayProtocolMigrationWorker
	}
	defer clear(secret[:])
	request, err := makeWindowsRelayMigrationVerifyHeadRequest(kind, plan.binding,
		head, hex.EncodeToString(nonce[:]), secret)
	if err != nil {
		return errWindowsRelayProtocolMigrationWorker
	}
	call, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	command := exec.CommandContext(call, plan.serverImage, "serve", argument)
	command.Dir = plan.workDir
	command.Env = []string{"PAWTALK_DATA_DIR=" + plan.dataDir, "SystemRoot=" + os.Getenv("SystemRoot")}
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	response, err := exchangeWindowsRelayMigrationWorker(call, request, command)
	if err != nil || call.Err() != nil || verifyStopped() != nil ||
		verifyWindowsRelayMigrationVerifyHeadResponse(kind, request, response, secret) != nil {
		return errWindowsRelayProtocolMigrationWorker
	}
	return nil
}
