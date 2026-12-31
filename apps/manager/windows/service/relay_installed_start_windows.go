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
	"sync"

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
	policy       *windowsRelayInstalledLaunchPolicy
	capabilities func(windowsRelayQualifiedInstalledPlan, *windows.SID, *windows.SID) (windows.Handle, *windowsRelayCheckpointLaunch, error)
	launch       func(context.Context, windowsRelayVerifiedLaunchPlan) (*windowsRelayManagedLaunch, error)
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
		volumeOwner:  windowsRelayPlanDataOwnerSecurity,
		capabilities: openWindowsRelayInstalledLaunchCapabilities, launch: startWindowsRelayManagedLaunch,
		// Stock artifacts do not have an approved installed Relay entry.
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
	var enrollment windows.Handle
	var pins *windowsRelayInstalledStartPins
	releaseStartup := sync.OnceValue(func() error {
		if pins != nil {
			pins.close()
		}
		var err error
		if enrollment != 0 {
			err = windows.CloseHandle(enrollment)
		}
		return errors.Join(err, registration.close())
	})
	handedOff := false
	defer func() {
		if !handedOff {
			if err := releaseStartup(); err != nil {
				result = errors.Join(result, err)
			}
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
	enrollment, err = openWindowsRelayEnrollmentLease(owner.root, system, service)
	if err != nil {
		return err
	}
	pins, err = pinWindowsRelayInstalledStart(plan, access.readOnly, access.volumeOwner)
	if err != nil {
		return err
	}
	if err := owner.requireInstalledStartAvailable(ctx); err != nil {
		return err
	}
	verified, err := access.policy.qualify(plan)
	if err != nil {
		return err
	}
	if access.capabilities == nil || access.launch == nil {
		return errWindowsRelayInstalledLaunchPolicyUnavailable
	}
	payload, checkpoint, err := access.capabilities(plan, system, service)
	if err != nil {
		return err
	}
	// The application maps LiveKit after its own startup. Keep that image
	// pinned after the registration and installation leases are released.
	liveKit := pins.liveKit
	pins.liveKit = nil
	verified.releaseCapabilities = sync.OnceFunc(func() {
		_ = liveKit.Close()
		if payload != 0 && payload != windows.InvalidHandle {
			_ = windows.CloseHandle(payload)
		}
		if checkpoint != nil {
			checkpoint.close()
		}
	})
	defer func() {
		if !handedOff {
			verified.releaseCapabilities()
		}
	}()
	if payload == 0 || payload == windows.InvalidHandle || checkpoint == nil {
		return errWindowsRelayLaunchPlan
	}
	verified.payload, verified.checkpoint = payload, checkpoint
	verified.releaseStartup = releaseStartup

	// startWindowsRelayManagedLaunch only creates the cancellable owner and
	// starts its goroutine. Claim it before Stop can lose the exact run.
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if err := owner.requireInstalledStartAvailableLocked(ctx); err != nil {
		return err
	}
	launch, err := access.launch(owner.life, verified)
	if err != nil {
		return err
	}
	if launch == nil {
		return errWindowsRelayLaunchPlan
	}
	var id [windowsRelayResidentID]byte
	_, _ = hex.Decode(id[:], []byte(plan.binding.RuntimeID))
	owner.run = &windowsRelayResidentRun{id: id, launch: launch}
	handedOff = true
	return nil
}

func (owner *windowsRelayResidentOwner) requireInstalledStartAvailable(ctx context.Context) error {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	return owner.requireInstalledStartAvailableLocked(ctx)
}

func (owner *windowsRelayResidentOwner) requireInstalledStartAvailableLocked(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if owner.closing || owner.life.Err() != nil || (owner.run != nil && owner.run.state() != windowsRelayResidentDrained) {
		return errWindowsRelayResidentOccupied
	}
	return nil
}

func validWindowsRelayInstalledStartSnapshot(root string, plan windowsRelayQualifiedInstalledPlan) bool {
	version := filepath.Base(plan.workDir)
	volume := filepath.Base(plan.dataDir)
	return filepath.IsAbs(root) && strings.EqualFold(root, plan.root) &&
		windowsRelayLaunchHex(plan.stateBinding, 2*sha256.Size) && windowsRelayLaunchHex(plan.archiveSHA256, 2*sha256.Size) &&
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
	installed, ownerFile, configFile                      *os.File
	installedParents, ownerParents, configParents, volume windowsRelayLaunchDirectories
	server, liveKit                                       *windowsRelayVerifiedImage
}

func pinWindowsRelayInstalledStart(plan windowsRelayQualifiedInstalledPlan,
	readOnly, volumeOwner func(windows.Handle) bool) (*windowsRelayInstalledStartPins, error) {
	return pinWindowsRelayInstalledStartMode(plan, readOnly, volumeOwner, false)
}

func pinWindowsRelayInstalledStartMode(plan windowsRelayQualifiedInstalledPlan,
	readOnly, volumeOwner func(windows.Handle) bool, controlWriteShare bool) (*windowsRelayInstalledStartPins, error) {
	pins := &windowsRelayInstalledStartPins{}
	pinned := false
	defer func() {
		if !pinned {
			pins.close()
		}
	}()
	var err error
	installedPath := filepath.Join(plan.root, "var", "lib", "pawtalk-manager", "installed.json")
	pins.installed, pins.installedParents, err = pinWindowsRelayPlanFileWithControlShare(installedPath, readOnly, controlWriteShare)
	if err != nil {
		return nil, err
	}
	const installedLimit = 4 * 1024 * 1024
	body, err := io.ReadAll(io.LimitReader(pins.installed, installedLimit+1))
	digest := sha256.Sum256(body)
	if err != nil || len(body) > installedLimit || hex.EncodeToString(digest[:]) != plan.stateBinding {
		return nil, errors.Join(errWindowsRelayInstalledPlan, err)
	}
	if plan.configSHA256 != "" {
		pins.configFile, pins.configParents, err = pinWindowsRelayPlanFileWithControlShare(filepath.Join(plan.root, "etc", "pawtalk", "config.env"), readOnly, controlWriteShare)
		if err != nil {
			return nil, err
		}
		config, readErr := io.ReadAll(io.LimitReader(pins.configFile, 4097))
		configDigest := sha256.Sum256(config)
		if readErr != nil || len(config) > 4096 || hex.EncodeToString(configDigest[:]) != plan.configSHA256 {
			return nil, errors.Join(errWindowsRelayInstalledPlan, readErr)
		}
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
	if pins.configFile != nil {
		_ = pins.configFile.Close()
	}
	pins.configParents.close()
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
