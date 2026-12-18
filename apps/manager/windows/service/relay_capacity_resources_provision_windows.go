//go:build windows

package main

import (
	"errors"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Reopen with DUP_HANDLE only for the same pinned process. Keeping the
// original SYNCHRONIZE handle prevents PID reuse while the offer is prepared.
func pinWindowsRelayResourceTarget(active *windowsRelayPinnedCommunitySession) (windows.Handle, error) {
	if active == nil || active.process == nil || active.process.server == 0 ||
		active.process.serverPID == 0 || !active.live() {
		return 0, errWindowsRelayCapacityResources
	}
	const access = windows.PROCESS_DUP_HANDLE | windows.PROCESS_QUERY_LIMITED_INFORMATION | windows.SYNCHRONIZE
	target, err := windows.OpenProcess(access, false, active.process.serverPID)
	if err != nil {
		return 0, errWindowsRelayCapacityResources
	}
	if pid, pidErr := windows.GetProcessId(target); pidErr != nil || pid != active.process.serverPID ||
		!windowsRelayProcessAlive(target) || !windowsRelayProcessInJob(target, active.process.job) ||
		!windowsRelayMatchesImage(target, active.plan.serverImage) ||
		!windowsRelayCommunityServiceIdentity(target, active.process.service) || !active.live() {
		_ = windows.CloseHandle(target)
		return 0, errWindowsRelayCapacityResources
	}
	return target, nil
}

// Native Community-only startup has not created a Relay payload directory.
// Its creation is permitted only after the selected P and closed C have been
// verified by the caller. The usual installed payload opener then rechecks
// exact path, NTFS, owner and ACL through a pinned handle.
func createWindowsRelayNativePayload(plan windowsRelayQualifiedInstalledPlan,
	system, service *windows.SID) error {
	if !plan.native || plan.genesis != "" || system == nil || service == nil ||
		!system.IsWellKnown(windows.WinLocalSystemSid) || !isWindowsRelayServiceSID(service) {
		return errWindowsRelayCapacityResources
	}
	parents, err := pinWindowsRelayLaunchDirectories(plan.dataDir)
	if err != nil {
		return errWindowsRelayCapacityResources
	}
	defer parents.close()
	if !windowsRelayPlanDataOwnerSecurity(parents[len(parents)-1]) {
		return errWindowsRelayCapacityResources
	}
	security, err := windowsRelayCheckpointDirectorySecurity(system, service)
	if err != nil {
		return errWindowsRelayCapacityResources
	}
	attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: security}
	path := filepath.Join(plan.dataDir, "relay-payload-"+plan.binding.RelayID+"-"+plan.binding.Generation)
	if err := windows.CreateDirectory(wide(path), &attributes); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return errWindowsRelayCapacityResources
	}
	descriptor, err := windows.SecurityDescriptorFromString("O:SYD:P(A;;GA;;;SY)")
	if err != nil {
		return errWindowsRelayCapacityResources
	}
	payload, err := openWindowsRelayInstalledPayload(plan, descriptor, system, service)
	if err != nil {
		return errWindowsRelayCapacityResources
	}
	defer windows.CloseHandle(payload)
	if !windowsRelayLaunchPayloadScope(payload, plan.binding) ||
		!windowsRelayLaunchPayloadMatches(payload, descriptor, service) {
		return errWindowsRelayCapacityResources
	}
	// The protected one-use Host intent was flushed before this directory was
	// created. If a crash loses the directory entry, restart cannot authorize
	// another offer for the same runtime. Directory handles have no documented
	// FlushFileBuffers durability guarantee on Windows.
	return nil
}

func windowsRelayResourcesCheckpointLimits(selected map[string]any) (windowsRelayCheckpointLimits, error) {
	limits, ok := selected["limits"].(map[string]any)
	if !ok {
		return windowsRelayCheckpointLimits{}, errWindowsRelayCapacityResources
	}
	plan, ok := selected["operatorPlan"].(map[string]any)
	if !ok {
		return windowsRelayCheckpointLimits{}, errWindowsRelayCapacityResources
	}
	checkpoint, ok := plan["checkpoint"].(map[string]any)
	if !ok {
		return windowsRelayCheckpointLimits{}, errWindowsRelayCapacityResources
	}
	parse := func(record map[string]any, name string) (uint64, bool) {
		return windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(record, name), true)
	}
	attachments, a := parse(checkpoint, "maxAttachments")
	broker, b := parse(checkpoint, "maxBrokerBytes")
	attachmentBytes, c := parse(limits, "maxAttachmentBytes")
	if !a || !b || !c || attachmentBytes > windowsRelayCapacityMaxInteger-broker {
		return windowsRelayCheckpointLimits{}, errWindowsRelayCapacityResources
	}
	result := windowsRelayCheckpointLimits{AttachmentLimit: int64(attachments),
		BrokerLimit: int64(broker), TotalLimit: int64(attachmentBytes + broker)}
	if !result.valid() {
		return windowsRelayCheckpointLimits{}, errWindowsRelayCapacityResources
	}
	return result, nil
}

func provisionWindowsRelayScopedResources(active *windowsRelayPinnedCommunitySession,
	selected map[string]any) (*windowsRelayScopedResourceOffer, error) {
	if active == nil || !active.plan.native || !active.live() {
		return nil, errWindowsRelayCapacityResources
	}
	system, service, err := windowsRelayEnrollmentSIDs(active.plan.root)
	if err != nil || system == nil || service == nil || !service.Equals(active.process.service) {
		return nil, errWindowsRelayCapacityResources
	}
	if err := createWindowsRelayNativePayload(active.plan, system, service); err != nil {
		return nil, errWindowsRelayCapacityResources
	}
	payload, checkpoint, err := openWindowsRelayInstalledLaunchCapabilities(active.plan, system, service)
	if err != nil {
		return nil, errWindowsRelayCapacityResources
	}
	failed := true
	defer func() {
		if failed {
			_ = windows.CloseHandle(payload)
			checkpoint.close()
		}
	}()
	descriptor, err := windows.SecurityDescriptorFromString("O:SYD:P(A;;GA;;;SY)")
	if err != nil || checkpoint.openBroker(active.plan.root, active.plan.dataDir,
		active.plan.binding, descriptor, service) != nil {
		return nil, errWindowsRelayCapacityResources
	}
	if _, err := windowsRelayResourcesCheckpointLimits(selected); err != nil {
		return nil, errWindowsRelayCapacityResources
	}
	target, err := pinWindowsRelayResourceTarget(active)
	if err != nil {
		return nil, errWindowsRelayCapacityResources
	}
	failed = false
	return &windowsRelayScopedResourceOffer{target: target, payload: payload, checkpoint: checkpoint}, nil
}

// A failed close-source attempt may still close its source. Never retry it.
func (offer *windowsRelayScopedResourceOffer) closeUnclaimedRemote() {
	if offer == nil || offer.target == 0 || offer.claimed {
		return
	}
	for i, handle := range offer.remote {
		if handle == 0 {
			continue
		}
		var local windows.Handle
		_ = windows.DuplicateHandle(offer.target, handle, windows.CurrentProcess(), &local,
			0, false, windows.DUPLICATE_SAME_ACCESS|windows.DUPLICATE_CLOSE_SOURCE)
		if local != 0 {
			_ = windows.CloseHandle(local)
		}
		offer.remote[i] = 0
	}
}

func (offer *windowsRelayScopedResourceOffer) closeLocal() {
	if offer == nil {
		return
	}
	if offer.payload != 0 {
		_ = windows.CloseHandle(offer.payload)
		offer.payload = 0
	}
	if offer.checkpoint != nil {
		offer.checkpoint.close()
		offer.checkpoint = nil
	}
	if offer.target != 0 {
		_ = windows.CloseHandle(offer.target)
		offer.target = 0
	}
}
