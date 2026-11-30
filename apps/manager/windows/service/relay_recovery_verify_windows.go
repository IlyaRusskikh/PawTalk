package main

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

const (
	windowsRelayRecoveryVerified      = "pawtalk-relay-recovery-verified-v1\n"
	windowsRelayRecoveryManifestLimit = 1 << 20
)

var errWindowsRelayRecoveryVerification = errors.New("Windows Relay recovery candidate verification failed")

type windowsRelayRecoveryVerification struct {
	archiveSQLite                            string
	revision                                 int64
	operation, authorityDigest, sqliteDigest string
	manifest                                 []byte
}

// The stopped recovery owner keeps the archive, candidate and installed plan
// pinned to the exact final checkpoint operation. This verifies content only;
// the caller must keep the Relay recovery barrier through candidate selection.
func verifyWindowsRelayRecoveryCandidate(ctx context.Context, plan windowsRelayQualifiedInstalledPlan, candidate string,
	checkpoint windowsRelayRecoveryVerification) error {
	volume := filepath.Base(candidate)
	dataRoot := filepath.Join(plan.root, "var", "lib", "pawtalk-data")
	if !strings.HasPrefix(volume, plan.binding.Project+"-restore-") ||
		!validWindowsRelayPlanVolume(plan.binding.Project, volume) ||
		!strings.EqualFold(candidate, filepath.Join(dataRoot, volume)) || strings.EqualFold(candidate, plan.dataDir) ||
		!windowsRelayLaunchHex(plan.binding.RelayID, 64) || !windowsRelayLaunchHex(plan.binding.Generation, 64) {
		return errWindowsRelayRecoveryVerification
	}
	image, err := openWindowsRelayVerifiedImage(plan.serverImage, plan.imageSHA256)
	if err != nil {
		return errors.Join(errWindowsRelayRecoveryVerification, err)
	}
	defer image.Close()
	if !windowsRelayPlanInstallerSecurity(windows.Handle(image.Fd())) ||
		!windowsRelayPlanInstallerParents(plan.workDir, image.directories) {
		return errWindowsRelayRecoveryVerification
	}
	leaf := "relay-payload-" + plan.binding.RelayID + "-" + plan.binding.Generation
	directories, err := pinWindowsRelayLaunchDirectories(filepath.Join(candidate, leaf))
	if err != nil {
		return errors.Join(errWindowsRelayRecoveryVerification, err)
	}
	defer directories.close()
	payload := directories[len(directories)-1]
	if !windowsRelayPlanDataOwnerSecurity(payload) || !windowsRelayPlanDataOwnerSecurity(directories[len(directories)-2]) {
		return errWindowsRelayRecoveryVerification
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, image.Name(), "relay-recovery-verify-windows")
	command.Dir = filepath.Dir(image.Name())
	command.Env = []string{}
	return exchangeWindowsRelayRecoveryVerification(command, payload, candidate, plan.binding, checkpoint)
}

func exchangeWindowsRelayRecoveryVerification(command *exec.Cmd, payload windows.Handle, candidate string,
	binding windowsRelayWorkerBinding, checkpoint windowsRelayRecoveryVerification) error {
	if len(checkpoint.manifest) == 0 || len(checkpoint.manifest) > windowsRelayRecoveryManifestLimit {
		return errWindowsRelayRecoveryVerification
	}
	process := windows.CurrentProcess()
	var inherited windows.Handle
	if err := windows.DuplicateHandle(process, payload, process, &inherited,
		windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, true, 0); err != nil {
		return errors.Join(errWindowsRelayRecoveryVerification, err)
	}
	defer windows.CloseHandle(inherited)
	command.SysProcAttr = &syscall.SysProcAttr{
		HideWindow: true, AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(inherited)},
	}
	command.Args = append(command.Args, strconv.FormatUint(uint64(inherited), 10), candidate, checkpoint.archiveSQLite,
		binding.RelayID, binding.Generation, strconv.FormatInt(checkpoint.revision, 10),
		checkpoint.operation, checkpoint.authorityDigest, checkpoint.sqliteDigest)
	var output windowsRelayPlanOutput
	command.Stdin = bytes.NewReader(checkpoint.manifest)
	command.Stdout = &output
	command.WaitDelay = time.Second
	if err := command.Run(); err != nil || output.data.String() != windowsRelayRecoveryVerified {
		return errors.Join(errWindowsRelayRecoveryVerification, err)
	}
	return nil
}
