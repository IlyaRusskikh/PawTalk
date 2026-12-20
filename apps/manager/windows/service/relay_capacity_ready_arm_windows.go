//go:build windows

package main

import (
	"context"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// First OPEN is confirmed only after the current SCM wrapper is demand-start
// with no SCM recovery actions. A partial transition leaves OPEN_INTENT closed
// and can be retried against the same pinned process and Host command.
func armWindowsRelayCapacityReadySCM(ctx context.Context, root string, wrapperPID uint32,
	stillCurrent func() bool) error {
	if ctx == nil || ctx.Err() != nil || wrapperPID == 0 || stillCurrent == nil || !stillCurrent() {
		return errWindowsRelayCapacityReadySCM
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return errWindowsRelayCapacityReadySCM
	}
	defer windows.CloseServiceHandle(scm)
	name := serviceName("server", root)
	handle, err := windows.OpenService(scm, wide(name), windows.SERVICE_QUERY_CONFIG|
		windows.SERVICE_QUERY_STATUS|windows.SERVICE_CHANGE_CONFIG)
	if err != nil {
		return errWindowsRelayCapacityReadySCM
	}
	service := &mgr.Service{Name: name, Handle: handle}
	defer service.Close()
	return armWindowsRelayCapacityReadyRegistration(service, executable(), root, wrapperPID,
		func() bool { return ctx.Err() == nil && stillCurrent() },
		service.ResetRecoveryActions,
		func() error { return windowsRelayEnrollmentStartType(service, windows.SERVICE_DEMAND_START) })
}

func windowsRelayCapacityReadySCMForProcess(root string, wrapperPID uint32) bool {
	if wrapperPID == 0 {
		return false
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(scm)
	name := serviceName("server", root)
	handle, err := windows.OpenService(scm, wide(name), windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	service := &mgr.Service{Name: name, Handle: handle}
	defer service.Close()
	return verifyWindowsRelayCapacityReadySCM(service, executable(), root, wrapperPID)
}

func armWindowsRelayCapacityReadyRegistration(service windowsRelayCapacityReadySCM,
	launcher, root string, wrapperPID uint32, stillCurrent func() bool,
	resetRecovery, setDemand func() error) error {
	if service == nil || wrapperPID == 0 || stillCurrent == nil ||
		resetRecovery == nil || setDemand == nil {
		return errWindowsRelayCapacityReadySCM
	}
	current := func() (uint32, bool) {
		config, err := service.Config()
		if err != nil || verifyWindowsRelayServiceConfig(config, launcher, root) != nil ||
			(config.StartType != windows.SERVICE_AUTO_START && config.StartType != windows.SERVICE_DEMAND_START) {
			return 0, false
		}
		status, err := service.Query()
		return config.StartType, err == nil && status.State == svc.Running && status.ProcessId == wrapperPID &&
			stillCurrent()
	}
	startType, ok := current()
	if !ok {
		return errWindowsRelayCapacityReadySCM
	}
	actions, err := service.RecoveryActions()
	if err != nil {
		return errWindowsRelayCapacityReadySCM
	}
	if len(actions) != 0 {
		if _, ok := current(); !ok || resetRecovery() != nil {
			return errWindowsRelayCapacityReadySCM
		}
		if _, ok := current(); !ok {
			return errWindowsRelayCapacityReadySCM
		}
		actions, err = service.RecoveryActions()
		if err != nil || len(actions) != 0 {
			return errWindowsRelayCapacityReadySCM
		}
	}
	if startType == windows.SERVICE_AUTO_START {
		if latest, ok := current(); !ok || latest != startType || setDemand() != nil {
			return errWindowsRelayCapacityReadySCM
		}
	}
	if !stillCurrent() || !verifyWindowsRelayCapacityReadySCM(service, launcher, root, wrapperPID) {
		return errWindowsRelayCapacityReadySCM
	}
	return nil
}
