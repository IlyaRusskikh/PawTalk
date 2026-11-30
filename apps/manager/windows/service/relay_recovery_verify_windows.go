package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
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
	windowsRelayRestoreMarkerLimit    = 512
)

var errWindowsRelayRecoveryVerification = errors.New("Windows Relay recovery candidate verification failed")

type windowsRelayRecoveryVerification struct {
	archiveSQLite                            string
	revision                                 int64
	operation, authorityDigest, sqliteDigest string
	restoreOperation                         string
	manifest                                 []byte
}

// The stopped recovery owner keeps the archive, candidate and installed plan
// pinned to the exact final checkpoint operation. The caller must keep the
// Relay recovery barrier through candidate selection.
func verifyWindowsRelayRecoveryCandidate(ctx context.Context, plan windowsRelayQualifiedInstalledPlan, candidate string,
	checkpoint windowsRelayRecoveryVerification) error {
	volume := filepath.Base(candidate)
	dataRoot := filepath.Join(plan.root, "var", "lib", "pawtalk-data")
	if !strings.HasPrefix(volume, plan.binding.Project+"-restore-") ||
		!validWindowsRelayPlanVolume(plan.binding.Project, volume) ||
		!strings.EqualFold(candidate, filepath.Join(dataRoot, volume)) || strings.EqualFold(candidate, plan.dataDir) ||
		!windowsRelayLaunchHex(plan.binding.RelayID, 64) || !windowsRelayLaunchHex(plan.binding.Generation, 64) ||
		!windowsRelayLaunchHex(checkpoint.restoreOperation, 64) {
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
	room := directories[len(directories)-2]
	if !windowsRelayPlanDataOwnerSecurity(payload) || !windowsRelayPlanDataOwnerSecurity(room) {
		return errWindowsRelayRecoveryVerification
	}
	owner, ownerParents, err := pinWindowsRelayRestoreOwner(candidate, plan.binding.Project, windowsRelayPlanDataOwnerSecurity)
	if err != nil {
		return err
	}
	defer ownerParents.close()
	defer owner.Close()
	control := filepath.Join(plan.root, "var", "lib", "pawtalk-manager")
	marker, parents, err := pinWindowsRelayRestoreMarker(control, candidate, room, plan.binding.Project,
		checkpoint.restoreOperation, windowsRelayRegistrationAnchorSecurity)
	if err != nil {
		return err
	}
	defer parents.close()
	defer marker.Close()
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, image.Name(), "relay-recovery-verify-windows")
	command.Dir = filepath.Dir(image.Name())
	command.Env = []string{}
	return exchangeWindowsRelayRecoveryVerification(command, payload, candidate, plan.binding, checkpoint)
}

func pinWindowsRelayRestoreOwner(candidate, project string, authorize func(windows.Handle) bool) (*os.File, windowsRelayLaunchDirectories, error) {
	owner, parents, err := pinWindowsRelayPlanFile(candidate+".owner", authorize)
	if err != nil {
		return nil, nil, errors.Join(errWindowsRelayRecoveryVerification, err)
	}
	body, err := io.ReadAll(io.LimitReader(owner, 65))
	if err == nil && string(body) == project {
		return owner, parents, nil
	}
	owner.Close()
	parents.close()
	return nil, nil, errors.Join(errWindowsRelayRecoveryVerification, err)
}

// Compare the host import record with the same candidate directory pinned for
// the child, and prevent mutation or replacement of that record during use.
func pinWindowsRelayRestoreMarker(control, candidate string, room windows.Handle, project, operation string,
	authorizeControl func(windows.Handle) bool) (*os.File, windowsRelayLaunchDirectories, error) {
	var info windows.ByHandleFileInformation
	if !windowsRelayLaunchHex(operation, 64) || windows.GetFileInformationByHandle(room, &info) != nil ||
		info.FileIndexHigh == 0 && info.FileIndexLow == 0 {
		return nil, nil, errWindowsRelayRecoveryVerification
	}
	volume := filepath.Base(candidate)
	marker, parents, err := pinWindowsRelayPlanFile(filepath.Join(control, volume+".relay-restore.json"), authorizeControl)
	if err != nil {
		return nil, nil, errors.Join(errWindowsRelayRecoveryVerification, err)
	}
	body, err := io.ReadAll(io.LimitReader(marker, windowsRelayRestoreMarkerLimit+1))
	if err == nil && len(body) <= windowsRelayRestoreMarkerLimit && authorizeControl(parents[len(parents)-1]) &&
		windowsRelayRestoreMarkerMatches(body, project, volume, operation, info) {
		return marker, parents, nil
	}
	marker.Close()
	parents.close()
	return nil, nil, errors.Join(errWindowsRelayRecoveryVerification, err)
}

func windowsRelayRestoreMarkerMatches(body []byte, project, volume, operation string, info windows.ByHandleFileInformation) bool {
	fields, err := windowsRelayPlanJSONObject(body)
	if err != nil || len(fields) != 6 || string(fields["schema"]) != "1" {
		return false
	}
	index := uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow)
	expected := map[string]string{
		"project": project, "volume": volume, "restoreOperation": operation,
		"volumeSerial": fmt.Sprintf("%08x", info.VolumeSerialNumber), "fileIndex": fmt.Sprintf("%016x", index),
	}
	for key, value := range expected {
		var actual string
		if !windowsRelayPlanString(fields[key], &actual) || actual != value {
			return false
		}
	}
	return true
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
