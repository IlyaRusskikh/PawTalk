package main

import (
	"errors"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

const windowsRelayCommunityRecoveryArgument = "relay-community-recovery-v1"

var errWindowsRelayCommunityRecovery = errors.New("Windows Community recovery launch could not be verified")

func windowsRelayRequestedCommunityRecovery(root string, args []string) (string, error) {
	for _, arg := range args {
		if !strings.HasPrefix(strings.ToLower(arg), "relay-community-recovery") {
			continue
		}
		if len(args) != 3 || args[1] != windowsRelayCommunityRecoveryArgument ||
			!strings.EqualFold(args[0], serviceName("server", root)) || !windowsRelayLaunchHex(args[2], 64) {
			return "", errWindowsRelayCommunityRecovery
		}
		return args[2], nil
	}
	return "", nil
}

func windowsRelayCommunityRecoveryOperation(root string) (string, error) {
	installed, err := readWindowsRelayPlanFile(filepath.Join(root, "var", "lib", "pawtalk-manager", "installed.json"),
		4*1024*1024, windowsRelayRegistrationAnchorSecurity)
	if err != nil {
		return "", errors.Join(errWindowsRelayCommunityRecovery, err)
	}
	fields, err := windowsRelayPlanJSONObject(installed)
	var project, volume, operation string
	if err != nil || !windowsRelayPlanString(fields["project"], &project) ||
		!strings.HasPrefix(project, "pawtalk-") || !windowsRelayLaunchHex(strings.TrimPrefix(project, "pawtalk-"), 12) ||
		!windowsRelayPlanString(fields["volume"], &volume) || volume == project || !validWindowsRelayPlanVolume(project, volume) ||
		!windowsRelayPlanString(fields["relayRoomRestoreOperation"], &operation) || !windowsRelayLaunchHex(operation, 64) {
		return "", errWindowsRelayCommunityRecovery
	}
	return operation, nil
}

type windowsRelayRecoveredCommunityLaunch struct {
	operation string
	postreset bool
	fence     windows.Handle
}

func openWindowsRelayRecoveredCommunityFence(root, expectedOperation string) (windows.Handle, func(), error) {
	if !windowsRelayExistingParkRoot(root) {
		return 0, nil, errWindowsRelayCommunityRecovery
	}
	local, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	token := windows.GetCurrentProcessToken()
	user, userErr := token.GetTokenUser()
	system, service, sidErr := windowsRelayEnrollmentSIDs(root)
	if err != nil || userErr != nil || sidErr != nil || !user.User.Sid.Equals(local) ||
		!windowsRelayTokenHasServiceSID(token, service) {
		return 0, nil, errWindowsRelayCommunityRecovery
	}
	enrollment, fence, err := openWindowsRelayEnrolledPark(root, system, service)
	if err != nil {
		return 0, nil, errors.Join(errWindowsRelayCommunityRecovery, err)
	}
	closeScope := func() {
		windows.CloseHandle(fence)
		windows.CloseHandle(enrollment)
	}
	operation, err := windowsRelayCommunityRecoveryOperation(root)
	if err != nil || operation != expectedOperation {
		closeScope()
		return 0, nil, errors.Join(errWindowsRelayCommunityRecovery, err)
	}
	return fence, closeScope, nil
}

func duplicateWindowsRelayRecoveryFence(fence windows.Handle) (windows.Handle, error) {
	if fence == 0 || fence == windows.InvalidHandle {
		return 0, errWindowsRelayCommunityRecovery
	}
	current := windows.CurrentProcess()
	var inherited windows.Handle
	if err := windows.DuplicateHandle(current, fence, current, &inherited, 0, true, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return 0, errors.Join(errWindowsRelayCommunityRecovery, err)
	}
	return inherited, nil
}

func requestWindowsRelayRecoveredCommunity(service windowsRelayParkSCM, launcher, root, operation string) error {
	if !windowsRelayLaunchHex(operation, 64) {
		return errWindowsRelayCommunityRecovery
	}
	config, err := stoppedWindowsRelayParkConfig(service, launcher, root)
	if err != nil {
		return errors.Join(errWindowsRelayCommunityRecovery, err)
	}
	latest, err := stoppedWindowsRelayParkConfig(service, launcher, root)
	if err != nil || latest.SidType != config.SidType {
		return errors.Join(errWindowsRelayCommunityRecovery, err)
	}
	return service.Start(windowsRelayCommunityRecoveryArgument, operation)
}

func startWindowsRelayRecoveredCommunity(root string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errWindowsRelayCommunityRecovery
	}
	root, err := filepath.Abs(root)
	if err != nil || !windowsRelayExistingParkRoot(root) {
		return errors.Join(errWindowsRelayCommunityRecovery, err)
	}
	// The enrollment marker and launch fence grant read access to the exact
	// Server service SID. The SCM wrapper checks both under that SID before
	// it can start a Job. The interactive administrator must not read them.
	operation, err := windowsRelayCommunityRecoveryOperation(root)
	if err != nil {
		return err
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(scm)
	name := serviceName("server", root)
	handle, err := windows.OpenService(scm, wide(name), windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS|windows.SERVICE_START)
	if err != nil {
		return err
	}
	service := &mgr.Service{Name: name, Handle: handle}
	defer service.Close()
	return requestWindowsRelayRecoveredCommunity(service, executable(), root, operation)
}
