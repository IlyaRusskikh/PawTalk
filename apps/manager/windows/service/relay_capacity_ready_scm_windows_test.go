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

func TestWindowsRelayReadyArmingBeforeFirstOpen(t *testing.T) {
	base, launcher, root := fixtureCapacityOrdinaryService(t)
	base.config.StartType = windows.SERVICE_AUTO_START
	service := &fixtureReadySCM{fixtureCapacityOrdinarySCM: base,
		actions: []mgr.RecoveryAction{{Type: mgr.ServiceRestart}}}
	reset, demand := 0, 0
	arm := func(live func() bool) error {
		return armWindowsRelayCapacityReadyRegistration(service, launcher, root, 91, live,
			func() error {
				reset++
				service.actions = nil
				return nil
			}, func() error {
				demand++
				if len(service.actions) != 0 {
					return errWindowsRelayCapacityReadySCM
				}
				service.config.StartType = windows.SERVICE_DEMAND_START
				return nil
			})
	}
	if arm(func() bool { return false }) == nil || reset != 0 || demand != 0 {
		t.Fatal("inactive process changed READY SCM registration")
	}
	if err := arm(func() bool { return true }); err != nil || reset != 1 || demand != 1 ||
		!verifyWindowsRelayCapacityReadySCM(service, launcher, root, 91) {
		t.Fatalf("current process did not arm READY SCM: err=%v reset=%d demand=%d", err, reset, demand)
	}
	if err := arm(func() bool { return true }); err != nil || reset != 1 || demand != 1 {
		t.Fatalf("exact retry changed READY SCM registration: err=%v reset=%d demand=%d", err, reset, demand)
	}
	service.config.StartType = windows.SERVICE_DISABLED
	if arm(func() bool { return true }) == nil || reset != 1 || demand != 1 {
		t.Fatal("operator-disabled service was rearmed")
	}
}

func TestWindowsRelayReadyArmingRetriesPartialSCMTransition(t *testing.T) {
	base, launcher, root := fixtureCapacityOrdinaryService(t)
	base.config.StartType = windows.SERVICE_AUTO_START
	service := &fixtureReadySCM{fixtureCapacityOrdinarySCM: base,
		actions: []mgr.RecoveryAction{{Type: mgr.ServiceRestart}}}
	setDemandCalls := 0
	arm := func() error {
		return armWindowsRelayCapacityReadyRegistration(service, launcher, root, 91,
			func() bool { return true },
			func() error { service.actions = nil; return nil },
			func() error {
				setDemandCalls++
				if setDemandCalls == 1 {
					return errWindowsRelayCapacityReadySCM
				}
				service.config.StartType = windows.SERVICE_DEMAND_START
				return nil
			})
	}
	if arm() == nil || verifyWindowsRelayCapacityReadySCM(service, launcher, root, 91) ||
		len(service.actions) != 0 || service.config.StartType != windows.SERVICE_AUTO_START {
		t.Fatal("partial SCM transition was treated as READY")
	}
	if err := arm(); err != nil || setDemandCalls != 2 ||
		!verifyWindowsRelayCapacityReadySCM(service, launcher, root, 91) {
		t.Fatalf("exact partial transition retry failed: %v", err)
	}
}
