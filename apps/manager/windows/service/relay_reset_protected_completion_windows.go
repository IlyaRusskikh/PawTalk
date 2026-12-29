//go:build windows

package main

import (
	"context"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// The selected SCM process must remain the same verified Manager image while
// health and the final Host/policy proof are collected. This is a private
// completion gate; a TUI request can never supply a PID or an executable.
func withWindowsRelayProtectedCommunityProcess(root string, use func() error) error {
	if use == nil {
		return errWindowsRelayProtectedReset
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	defer windows.CloseServiceHandle(scm)
	name := serviceName("server", root)
	handle, err := windows.OpenService(scm, wide(name), windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	service := &mgr.Service{Name: name, Handle: handle}
	defer service.Close()
	config, err := service.Config()
	if err != nil || verifyWindowsRelayServiceConfig(config, executable(), root) != nil {
		return errWindowsRelayProtectedReset
	}
	status, err := service.Query()
	if err != nil || status.State != svc.Running || status.ProcessId == 0 {
		return errWindowsRelayProtectedReset
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE,
		false, status.ProcessId)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	defer windows.CloseHandle(process)
	if !windowsRelayMatchesImage(process, executable()) || !windowsRelayProcessAlive(process) {
		return errWindowsRelayProtectedReset
	}
	if err := use(); err != nil {
		return err
	}
	latest, err := service.Query()
	if err != nil || latest.State != svc.Running || latest.ProcessId != status.ProcessId ||
		!windowsRelayProcessAlive(process) {
		return errWindowsRelayProtectedReset
	}
	return nil
}

func windowsRelayProtectedCommunityHealth(ctx context.Context, root, operation, expectedIdentity string) error {
	if ctx == nil || ctx.Err() != nil || !windowsRelayLaunchHex(operation, 64) ||
		!windowsRelayLaunchHex(expectedIdentity, 64) {
		return errWindowsRelayProtectedReset
	}
	call, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	return withShippedWindowsRelayWorker(base(), func(script string, env []string) error {
		command := python(call, script, "--root", root, "check-protected-reset-community-health", operation)
		command.Dir, command.Env = base(), env
		var output windowsRelayResetBoundedOutput
		command.Stdout = &output
		command.Stderr = nil
		if err := command.Run(); err != nil || call.Err() != nil ||
			output.String() != expectedIdentity+"\n" {
			return errWindowsRelayProtectedReset
		}
		return nil
	})
}

func windowsRelayProtectedCommunityIdentity(root string) (string, error) {
	installed, err := readWindowsRelayPlanFile(filepath.Join(root, "var", "lib", "pawtalk-manager", "installed.json"),
		4*1024*1024, windowsRelayRegistrationAnchorSecurity)
	if err != nil {
		return "", errWindowsRelayProtectedReset
	}
	fields, err := windowsRelayPlanJSONObject(installed)
	var identity string
	if err != nil || !windowsRelayPlanString(fields["identity"], &identity) ||
		!windowsRelayLaunchHex(identity, 64) {
		return "", errWindowsRelayProtectedReset
	}
	return identity, nil
}
