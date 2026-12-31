//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type windowsRelayProtectedResetBootstrap struct {
	Binding            windowsRelayWorkerBinding        `json:"binding"`
	PreviousRelayID    string                           `json:"previousRelayId"`
	PreviousGeneration string                           `json:"previousGeneration"`
	Head               windowsRelayDenyTransitionHead   `json:"head"`
	Nonce              string                           `json:"nonce"`
	Key                string                           `json:"key"`
	RestoreOperation   string                           `json:"restoreOperation,omitempty"`
	RetirementDigest   string                           `json:"retirementDigest"`
	DenyPolicy         windowsRelayProtectedResetPolicy `json:"denyPolicy"`
}

type windowsRelayProtectedResetPolicy struct {
	Protocol     int                            `json:"protocol"`
	PreviousHead windowsRelayDenyTransitionHead `json:"previousHead"`
	PolicyDigest string                         `json:"policyDigest"`
}

func newWindowsRelayProtectedResetBootstrap(scope windowsRelayProtectedResetScope,
	restoreOperation, retirementDigest string) (windowsRelayProtectedResetBootstrap, [32]byte, error) {
	var denied windowsRelayProtectedResetBootstrap
	var secret [32]byte
	if !scope.valid() || !windowsRelayLaunchHex(retirementDigest, 64) ||
		(restoreOperation != "" && !windowsRelayLaunchHex(restoreOperation, 64)) {
		return denied, secret, errWindowsRelayProtectedReset
	}
	var nonce [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return denied, [32]byte{}, errWindowsRelayProtectedReset
	}
	if _, err := rand.Read(nonce[:]); err != nil {
		clear(secret[:])
		return denied, [32]byte{}, errWindowsRelayProtectedReset
	}
	if secret == [32]byte{} || nonce == [32]byte{} {
		clear(secret[:])
		return denied, [32]byte{}, errWindowsRelayProtectedReset
	}
	config := windowsRelayProtectedResetBootstrap{
		Binding: windowsRelayWorkerBinding{Project: scope.Project, RelayID: scope.RelayID,
			Generation: scope.Generation, RuntimeID: scope.RuntimeID},
		PreviousRelayID: scope.RelayID, PreviousGeneration: scope.PreviousGeneration,
		Head: scope.Head, Nonce: hex.EncodeToString(nonce[:]), Key: hex.EncodeToString(secret[:]),
		RestoreOperation: restoreOperation, RetirementDigest: retirementDigest,
		DenyPolicy: windowsRelayProtectedResetPolicy{Protocol: scope.Protocol, PreviousHead: scope.PreviousHead,
			PolicyDigest: scope.PolicyDigest},
	}
	if config.DenyPolicy.Protocol == 0 {
		config.DenyPolicy.Protocol = 3
	}
	return config, secret, nil
}

func encodeWindowsRelayProtectedResetBootstrap(config windowsRelayProtectedResetBootstrap) ([]byte, error) {
	if !windowsRelayLaunchHex(config.Binding.RelayID, 64) || !windowsRelayLaunchHex(config.Binding.Generation, 64) ||
		!windowsRelayLaunchHex(config.Binding.RuntimeID, 32) || !windowsRelayLaunchHex(config.Nonce, 64) ||
		!windowsRelayLaunchHex(config.Key, 64) || !windowsRelayLaunchHex(config.RetirementDigest, 64) ||
		(config.DenyPolicy.Protocol != 3 && config.DenyPolicy.Protocol != 4 && config.DenyPolicy.Protocol != 5) ||
		!config.DenyPolicy.PreviousHead.valid() ||
		!windowsRelayLaunchHex(config.DenyPolicy.PolicyDigest, 64) || !config.Head.valid() {
		return nil, errWindowsRelayProtectedReset
	}
	raw, err := json.Marshal(config)
	if err != nil || len(raw) >= windowsRelayResetPeerFrameLimit {
		return nil, errWindowsRelayProtectedReset
	}
	return raw, nil
}

// Launch only the installed one-shot Server writer. The caller must own the
// stopped SCM/fence check, exact durable consent, native Host operation lease,
// and payload retirement. This helper does not publish an operator entry.
func withVerifiedWindowsRelayProtectedResetServerPeer(ctx context.Context, root, room,
	version, binding string, serverDigest [sha256.Size]byte, fence, volume windows.Handle,
	use func(io.Writer, io.Reader) error) error {
	if ctx == nil || ctx.Err() != nil || root == "" || room == "" ||
		!windowsRelayLaunchHex(binding, 64) || serverDigest == [sha256.Size]byte{} ||
		fence == 0 || volume == 0 || use == nil {
		return errWindowsRelayProtectedReset
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return errWindowsRelayProtectedReset
	}
	if _, local := windowsRelayLocalLaunchPath(root); !local ||
		!filepath.IsAbs(room) || filepath.Dir(room) != filepath.Join(root, "var", "lib", "pawtalk-data") ||
		!validWindowsRelayPlanVersion(version) ||
		!windowsRelayRetirementFence(root, fence) {
		return errWindowsRelayProtectedReset
	}
	if _, err := localWindowsRelaySystem(); err != nil {
		return errWindowsRelayProtectedReset
	}
	imagePath := filepath.Join(root, "opt", "pawtalk-server", version, "pawtalk-server.exe")
	image, err := openWindowsRelayVerifiedImage(imagePath, serverDigest)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	defer image.Close()
	parent, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE,
		true, windows.GetCurrentProcessId())
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	defer windows.CloseHandle(parent)
	inheritedFence, err := duplicateWindowsRelayRecoveryFence(fence)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	defer windows.CloseHandle(inheritedFence)
	inheritedVolume, err := duplicateWindowsRelayRecoveryFence(volume)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	defer windows.CloseHandle(inheritedVolume)
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	defer windows.CloseHandle(job)
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		return errWindowsRelayProtectedReset
	}
	command := exec.CommandContext(ctx, imagePath, "relay-reset-worker-windows", root, room, binding,
		strconv.FormatUint(uint64(parent), 10), strconv.FormatUint(uint64(inheritedFence), 10),
		strconv.FormatUint(uint64(inheritedVolume), 10))
	command.Dir = filepath.Dir(imagePath)
	command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, AdditionalInheritedHandles: []syscall.Handle{
		syscall.Handle(parent), syscall.Handle(inheritedFence), syscall.Handle(inheritedVolume)}}
	command.WaitDelay = time.Second
	command.Stderr = io.Discard
	input, err := command.StdinPipe()
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	output, err := command.StdoutPipe()
	if err != nil {
		input.Close()
		return errWindowsRelayProtectedReset
	}
	if err := command.Start(); err != nil {
		input.Close()
		output.Close()
		return errWindowsRelayProtectedReset
	}
	defer func() {
		input.Close()
		output.Close()
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	}()
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false,
		uint32(command.Process.Pid))
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	assigned := windows.AssignProcessToJobObject(job, process)
	windows.CloseHandle(process)
	if assigned != nil || ctx.Err() != nil || !windowsRelayRetirementFence(root, fence) {
		return errWindowsRelayProtectedReset
	}
	if err := use(input, output); err != nil {
		return errors.Join(errWindowsRelayProtectedReset, err)
	}
	if err := input.Close(); err != nil {
		return errWindowsRelayProtectedReset
	}
	if err := command.Wait(); err != nil || ctx.Err() != nil {
		return errors.Join(errWindowsRelayProtectedReset, err)
	}
	return nil
}
