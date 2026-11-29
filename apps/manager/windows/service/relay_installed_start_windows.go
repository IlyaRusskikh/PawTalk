package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

var errWindowsRelayInstalledLaunchPolicyUnavailable = errors.New("Windows Relay installed launch policy is unavailable")

type windowsRelayInstalledStartAccess struct {
	inspect      func(context.Context) (windowsRelayQualifiedInstalledPlan, error)
	registration func(context.Context, string) (*windowsRelayRegistrationLease, error)
	journal      func(string) (*windowsRelayEnrollmentJournal, error)
	serviceSIDs  func(string) (*windows.SID, *windows.SID, error)
	readOnly     func(windows.Handle) bool
	volumeOwner  func(windows.Handle) bool
}

// Only the resident trusted owner can request preparation from its local
// installation. The private status/stop pipe cannot select a launch plan.
func (owner *windowsRelayResidentOwner) startInstalled(ctx context.Context) error {
	return owner.startInstalledWith(ctx, windowsRelayInstalledStartAccess{
		inspect: owner.inspectInstalledPlan, registration: acquireWindowsRelayRegistration,
		journal: func(root string) (*windowsRelayEnrollmentJournal, error) {
			return pinWindowsRelayEnrollmentJournal(root, false)
		},
		serviceSIDs: windowsRelayEnrollmentSIDs, readOnly: windowsRelayRegistrationAnchorSecurity,
		volumeOwner: windowsRelayPlanDataOwnerSecurity,
	})
}

func (owner *windowsRelayResidentOwner) startInstalledWith(ctx context.Context, access windowsRelayInstalledStartAccess) (result error) {
	if err := owner.requireInstalledStartAvailable(ctx); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopWithOwner := context.AfterFunc(owner.life, cancel)
	defer stopWithOwner()
	// The inspector takes Python's operation.lock. Never hold the native
	// registration interlock while waiting for that independent lock.
	plan, err := access.inspect(ctx)
	if err != nil {
		return err
	}
	if err := owner.requireInstalledStartAvailable(ctx); err != nil {
		return err
	}
	if !validWindowsRelayInstalledStartSnapshot(owner.root, plan) {
		return errWindowsRelayInstalledPlan
	}
	registration, err := access.registration(ctx, owner.root)
	if err != nil {
		return err
	}
	defer func() {
		if err := registration.close(); err != nil {
			result = errors.Join(result, err)
		}
	}()
	if err := owner.requireInstalledStartAvailable(ctx); err != nil {
		return err
	}
	journal, err := access.journal(owner.root)
	if err != nil {
		return err
	}
	defer journal.close()
	if err := requireWindowsRelayCompletedEnrollment(journal, plan.binding.Project); err != nil {
		return err
	}
	system, service, err := access.serviceSIDs(owner.root)
	if err != nil {
		return err
	}
	enrollment, err := openWindowsRelayEnrollmentLease(owner.root, system, service)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(enrollment)
	pins, err := pinWindowsRelayInstalledStart(plan, access.readOnly, access.volumeOwner)
	if err != nil {
		return err
	}
	defer pins.close()
	if err := owner.requireInstalledStartAvailable(ctx); err != nil {
		return err
	}
	// Preparing these handles cannot select the Server entry point, configure
	// a broker, or authorize writing protected Relay state.
	return errWindowsRelayInstalledLaunchPolicyUnavailable
}

func (owner *windowsRelayResidentOwner) requireInstalledStartAvailable(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.closing || owner.life.Err() != nil || (owner.run != nil && owner.run.state() != windowsRelayResidentDrained) {
		return errWindowsRelayResidentOccupied
	}
	return nil
}

func validWindowsRelayInstalledStartSnapshot(root string, plan windowsRelayQualifiedInstalledPlan) bool {
	version := filepath.Base(plan.workDir)
	volume := filepath.Base(plan.dataDir)
	return filepath.IsAbs(root) && strings.EqualFold(root, plan.root) &&
		windowsRelayLaunchHex(plan.stateBinding, 2*sha256.Size) &&
		strings.HasPrefix(plan.binding.Project, "pawtalk-") &&
		windowsRelayLaunchHex(strings.TrimPrefix(plan.binding.Project, "pawtalk-"), 12) &&
		windowsRelayLaunchHex(plan.binding.RelayID, 64) && windowsRelayLaunchHex(plan.binding.Generation, 64) &&
		windowsRelayLaunchHex(plan.binding.RuntimeID, 32) && plan.binding.RuntimeID != strings.Repeat("0", 32) &&
		(plan.genesis == "" || windowsRelayLaunchHex(plan.genesis, 64)) &&
		validWindowsRelayPlanVersion(version) && validWindowsRelayPlanVolume(plan.binding.Project, volume) &&
		strings.EqualFold(plan.workDir, filepath.Join(root, "opt", "pawtalk-server", version)) &&
		strings.EqualFold(plan.serverImage, filepath.Join(plan.workDir, "pawtalk-server.exe")) &&
		strings.EqualFold(plan.liveKitImage, filepath.Join(plan.workDir, "livekit-server.exe")) &&
		strings.EqualFold(plan.dataDir, filepath.Join(root, "var", "lib", "pawtalk-data", volume)) &&
		plan.imageSHA256 != ([sha256.Size]byte{}) && plan.liveKitSHA256 != ([sha256.Size]byte{})
}

type windowsRelayInstalledStartPins struct {
	installed, ownerFile                   *os.File
	installedParents, ownerParents, volume windowsRelayLaunchDirectories
	server, liveKit                        *windowsRelayVerifiedImage
}

func pinWindowsRelayInstalledStart(plan windowsRelayQualifiedInstalledPlan,
	readOnly, volumeOwner func(windows.Handle) bool) (*windowsRelayInstalledStartPins, error) {
	pins := &windowsRelayInstalledStartPins{}
	pinned := false
	defer func() {
		if !pinned {
			pins.close()
		}
	}()
	var err error
	installedPath := filepath.Join(plan.root, "var", "lib", "pawtalk-manager", "installed.json")
	pins.installed, pins.installedParents, err = pinWindowsRelayPlanFile(installedPath, readOnly)
	if err != nil {
		return nil, err
	}
	const installedLimit = 4 * 1024 * 1024
	body, err := io.ReadAll(io.LimitReader(pins.installed, installedLimit+1))
	digest := sha256.Sum256(body)
	if err != nil || len(body) > installedLimit || hex.EncodeToString(digest[:]) != plan.stateBinding {
		return nil, errors.Join(errWindowsRelayInstalledPlan, err)
	}
	pins.server, err = openWindowsRelayVerifiedImage(plan.serverImage, plan.imageSHA256)
	if err != nil || !readOnly(windows.Handle(pins.server.Fd())) {
		return nil, errors.Join(errWindowsRelayInstalledPlan, err)
	}
	pins.liveKit, err = openWindowsRelayVerifiedImage(plan.liveKitImage, plan.liveKitSHA256)
	if err != nil || !readOnly(windows.Handle(pins.liveKit.Fd())) {
		return nil, errors.Join(errWindowsRelayInstalledPlan, err)
	}
	pins.volume, err = pinWindowsRelayLaunchDirectories(plan.dataDir)
	if err != nil || !volumeOwner(pins.volume[len(pins.volume)-1]) {
		return nil, errors.Join(errWindowsRelayInstalledPlan, err)
	}
	pins.ownerFile, pins.ownerParents, err = pinWindowsRelayPlanFile(plan.dataDir+".owner", volumeOwner)
	if err != nil {
		return nil, err
	}
	project, err := io.ReadAll(io.LimitReader(pins.ownerFile, 65))
	if err != nil || string(project) != plan.binding.Project {
		return nil, errors.Join(errWindowsRelayInstalledPlan, err)
	}
	pinned = true
	return pins, nil
}

func (pins *windowsRelayInstalledStartPins) close() {
	if pins.ownerFile != nil {
		_ = pins.ownerFile.Close()
	}
	pins.ownerParents.close()
	pins.volume.close()
	if pins.liveKit != nil {
		_ = pins.liveKit.Close()
	}
	if pins.server != nil {
		_ = pins.server.Close()
	}
	if pins.installed != nil {
		_ = pins.installed.Close()
	}
	pins.installedParents.close()
}
