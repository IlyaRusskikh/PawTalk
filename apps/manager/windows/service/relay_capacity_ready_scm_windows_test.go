//go:build windows

package main

import (
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

type fixtureReadySCM struct {
	*fixtureCapacityOrdinarySCM
	actions []mgr.RecoveryAction
}

func (s *fixtureReadySCM) RecoveryActions() ([]mgr.RecoveryAction, error) {
	return s.actions, nil
}

func TestWindowsRelayReadySCMFailureSeparatesRegistrationAndRecovery(t *testing.T) {
	base, launcher, root := fixtureCapacityOrdinaryService(t)
	base.status = svc.Status{State: svc.Stopped}
	service := &fixtureReadySCM{fixtureCapacityOrdinarySCM: base}
	if got := windowsRelayCapacityReadySCMFailure(service, launcher, root, 0); got != 0 ||
		!verifyWindowsRelayCapacityReadySCM(service, launcher, root, 0) {
		t.Fatalf("valid stopped READY service rejected: %d", got)
	}
	service.config.StartType = windows.SERVICE_AUTO_START
	if got := windowsRelayCapacityReadySCMFailure(service, launcher, root, 0); got != 4 {
		t.Fatalf("auto-start service failure=%d", got)
	}
	service.config.StartType = windows.SERVICE_DEMAND_START
	service.actions = []mgr.RecoveryAction{{Type: mgr.ServiceRestart}}
	if got := windowsRelayCapacityReadySCMFailure(service, launcher, root, 0); got != 6 {
		t.Fatalf("recovery-enabled service failure=%d", got)
	}
	service.actions = nil
	service.status = svc.Status{State: svc.Running, ProcessId: 91}
	if got := windowsRelayCapacityReadySCMFailure(service, launcher, root, 0); got != 8 {
		t.Fatalf("running service reported stopped: %d", got)
	}
}
