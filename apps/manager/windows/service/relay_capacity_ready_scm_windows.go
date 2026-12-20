//go:build windows

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

var errWindowsRelayCapacityReadySCM = errors.New("Windows Relay READY SCM epoch is unavailable")

type windowsRelayCapacityReadySCM interface {
	Config() (mgr.Config, error)
	Query() (svc.Status, error)
	RecoveryActions() ([]mgr.RecoveryAction, error)
}

// Enrollment makes the managed service demand-start and clears its recovery
// actions. Recheck the live SCM registration before every retirement or F
// permit; a stale enrolled marker cannot prove this state.
func verifyWindowsRelayCapacityReadySCM(service windowsRelayCapacityReadySCM,
	launcher, root string, runningPID uint32) bool {
	if service == nil {
		return false
	}
	config, err := service.Config()
	if err != nil || verifyWindowsRelayServiceConfig(config, launcher, root) != nil ||
		config.StartType != windows.SERVICE_DEMAND_START {
		return false
	}
	actions, err := service.RecoveryActions()
	if err != nil || len(actions) != 0 {
		return false
	}
	status, err := service.Query()
	if err != nil {
		return false
	}
	if runningPID == 0 {
		return status.State == svc.Stopped && status.ProcessId == 0
	}
	return status.State == svc.Running && status.ProcessId == runningPID
}

// Windows PID reuse is disambiguated by the 64-bit creation FILETIME pinned
// in C. An inaccessible process is ambiguous and never treated as exited.
func windowsRelayCapacityOldEpochExited(epoch map[string]any) bool {
	pidValue, ok := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(epoch, "serverPID"), true)
	created := windowsRelayCapacityRecordString(epoch, "serverCreatedFiletime")
	if !ok || pidValue > 1<<32-1 || len(created) != 16 ||
		!windowsRelayLaunchHex(created, 16) || created == "0000000000000000" {
		return false
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE,
		false, uint32(pidValue))
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return true
	}
	if err != nil {
		return false
	}
	defer windows.CloseHandle(process)
	var started, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(process, &started, &exited, &kernel, &user) != nil {
		return false
	}
	actual := fmt.Sprintf("%016x", uint64(started.HighDateTime)<<32|uint64(started.LowDateTime))
	if actual != created {
		return true
	}
	status, waitErr := windows.WaitForSingleObject(process, 0)
	return waitErr == nil && status == uint32(windows.WAIT_OBJECT_0)
}

func windowsRelayCapacityPinnedSessionNonce(runtime string, secret [32]byte) string {
	mac := hmac.New(sha256.New, secret[:])
	_, _ = mac.Write([]byte(windowsRelayCapacityPlanSessionDomain))
	_, _ = mac.Write([]byte(runtime))
	return fmt.Sprintf("%x", mac.Sum(nil))
}

func windowsRelayCapacityEpochFromRecord(record map[string]any) map[string]string {
	if record == nil {
		return nil
	}
	return map[string]string{
		"serverPID":             windowsRelayCapacityRecordString(record, "serverPID"),
		"serverCreatedFiletime": windowsRelayCapacityRecordString(record, "serverCreatedFiletime"),
		"serverServiceSID":      windowsRelayCapacityRecordString(record, "serverServiceSID"),
		"serverImageSHA256":     windowsRelayCapacityRecordString(record, "serverImageSHA256"),
	}
}

func windowsRelayCapacityRestartEpochDifferent(old map[string]any, next map[string]string) bool {
	return windowsRelayCapacityRecordString(old, "serverPID") != next["serverPID"] ||
		windowsRelayCapacityRecordString(old, "serverCreatedFiletime") != next["serverCreatedFiletime"]
}
