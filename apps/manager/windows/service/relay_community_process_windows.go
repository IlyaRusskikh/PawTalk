package main

import (
	"errors"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// This is an observation prerequisite for an eventual in-process Relay Host
// channel. It does not open a channel or authorize a Relay owner.
var errWindowsRelayCommunityProcess = errors.New("ordinary Community Server process could not be pinned")

const windowsJobObjectBasicProcessIDList = 3
const windowsRelayCommunityJobProcessLimit = 64

type windowsRelayCommunityProcess struct {
	root       string
	image      *windowsRelayVerifiedImage
	imagePath  string
	server     windows.Handle
	controller windows.Handle
	wrapper    windows.Handle
	job        windows.Handle
	serverPID  uint32
	parentPID  uint32
	wrapperPID uint32
	service    *windows.SID
}

func (pinned *windowsRelayCommunityProcess) close() {
	if pinned == nil {
		return
	}
	for _, handle := range []windows.Handle{pinned.server, pinned.controller, pinned.wrapper, pinned.job} {
		if handle != 0 {
			_ = windows.CloseHandle(handle)
		}
	}
	*pinned = windowsRelayCommunityProcess{}
}

func (pinned *windowsRelayCommunityProcess) live() bool {
	return pinned.liveReason() == 0
}

// Diagnostic codes describe which part of the exact process proof failed.
// They contain no PID, path, identity or Host authority material.
func (pinned *windowsRelayCommunityProcess) liveReason() uint32 {
	if pinned == nil || pinned.serverPID == 0 || pinned.parentPID == 0 || pinned.wrapperPID == 0 {
		return 1
	}
	if !windowsRelayProcessAlive(pinned.server) {
		return 2
	}
	if !windowsRelayProcessAlive(pinned.controller) {
		return 3
	}
	if !windowsRelayProcessAlive(pinned.wrapper) {
		return 4
	}
	if pinned.image != nil {
		if pinned.image.File == nil {
			return 5
		}
		if _, err := pinned.image.Stat(); err != nil {
			return 5
		}
	}
	if reason := pinned.uniqueImageReason(); reason != 0 {
		return reason
	}
	for _, item := range []struct {
		handle windows.Handle
		pid    uint32
	}{{pinned.server, pinned.serverPID}, {pinned.controller, pinned.parentPID}, {pinned.wrapper, pinned.wrapperPID}} {
		actual, err := windows.GetProcessId(item.handle)
		if err != nil || actual != item.pid ||
			item.handle != pinned.wrapper && !windowsRelayProcessInJob(item.handle, pinned.job) {
			return 7
		}
	}
	if pinned.service != nil && (!windowsRelayCommunityServiceIdentity(pinned.wrapper, pinned.service) ||
		!windowsRelayCommunityServiceIdentity(pinned.controller, pinned.service) ||
		!windowsRelayCommunityServiceIdentity(pinned.server, pinned.service)) {
		return 8
	}
	if !windowsRelayJobMemberHasParent(pinned.serverPID, pinned.parentPID) ||
		!windowsRelayJobMemberHasParent(pinned.parentPID, pinned.wrapperPID) {
		return 9
	}
	return 0
}

func windowsRelayProcessInJob(process, job windows.Handle) bool {
	if process == 0 || job == 0 {
		return false
	}
	var assigned int32
	ok, _, _ := windowsRelayIsProcessInJob.Call(uintptr(process), uintptr(job), uintptr(unsafe.Pointer(&assigned)))
	return ok != 0 && assigned != 0
}

func (pinned *windowsRelayCommunityProcess) uniqueImageReason() uint32 {
	if pinned.imagePath == "" {
		return 10
	}
	// Job membership and process liveness are separate Windows snapshots.
	// A short-lived non-Server child can exit between them. Retry only an
	// inconclusive observation; a second Server image is a definite denial.
	deadline := time.Now().Add(250 * time.Millisecond)
	for {
		result := pinned.uniqueImageSnapshot()
		if result == windowsRelayUniqueImageConfirmed {
			return 0
		}
		if result == windowsRelayUniqueImageDuplicate {
			return 6
		}
		if time.Now().After(deadline) {
			return 10
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type windowsRelayUniqueImageResult uint8

const (
	windowsRelayUniqueImageUncertain windowsRelayUniqueImageResult = iota
	windowsRelayUniqueImageConfirmed
	windowsRelayUniqueImageDuplicate
)

func (pinned *windowsRelayCommunityProcess) uniqueImageSnapshot() windowsRelayUniqueImageResult {
	pids, err := windowsRelayCommunityJobPIDs(pinned.job)
	if err != nil {
		return windowsRelayUniqueImageUncertain
	}
	found := false
	uncertain := false
	for _, pid := range pids {
		if pid == pinned.serverPID {
			found = true
			continue
		}
		process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
		if err != nil {
			uncertain = true
			continue
		}
		match := windowsRelayMatchesImage(process, pinned.imagePath)
		alive := windowsRelayProcessAlive(process)
		_ = windows.CloseHandle(process)
		if match {
			return windowsRelayUniqueImageDuplicate
		}
		if !alive {
			uncertain = true
		}
	}
	if !found || uncertain {
		return windowsRelayUniqueImageUncertain
	}
	return windowsRelayUniqueImageConfirmed
}

func windowsRelayCommunityJobPIDs(job windows.Handle) ([]uint32, error) {
	if job == 0 {
		return nil, errWindowsRelayCommunityProcess
	}
	var list struct {
		assigned uint32
		listed   uint32
		ids      [windowsRelayCommunityJobProcessLimit]uintptr
	}
	if err := windows.QueryInformationJobObject(job, windowsJobObjectBasicProcessIDList,
		uintptr(unsafe.Pointer(&list)), uint32(unsafe.Sizeof(list)), nil); err != nil ||
		list.listed == 0 || list.listed > windowsRelayCommunityJobProcessLimit || list.assigned != list.listed {
		return nil, errWindowsRelayCommunityProcess
	}
	result := make([]uint32, 0, list.listed)
	seen := make(map[uint32]bool, list.listed)
	for _, raw := range list.ids[:list.listed] {
		pid := uint32(raw)
		if raw == 0 || uintptr(pid) != raw || seen[pid] {
			return nil, errWindowsRelayCommunityProcess
		}
		seen[pid] = true
		result = append(result, pid)
	}
	return result, nil
}

// Select only a grandchild of the authenticated SCM wrapper in its exact Job.
// The raw image selector is kept private to this proof primitive and its tests.
func pinWindowsRelayCommunityProcessForImage(previous *windowsRelayObservedPreviousJob, expectedImage string) (_ *windowsRelayCommunityProcess, result error) {
	// Job membership and the process tree are separate Windows snapshots. A
	// newly launched grandchild can be visible in one before the other. Admit
	// only after a complete proof from one attempt; transient observations may
	// be retried for a bounded interval without relaxing any predicate.
	deadline := time.Now().Add(250 * time.Millisecond)
	for {
		pinned, err := pinWindowsRelayCommunityProcessForImageOnce(previous, expectedImage)
		if err == nil {
			return pinned, nil
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func pinWindowsRelayCommunityProcessForImageOnce(previous *windowsRelayObservedPreviousJob, expectedImage string) (_ *windowsRelayCommunityProcess, result error) {
	if previous == nil || previous.wrapper == 0 || previous.job == 0 || previous.wrapperPID == 0 ||
		!filepath.IsAbs(expectedImage) || !windowsRelayProcessAlive(previous.wrapper) {
		return nil, errWindowsRelayCommunityProcess
	}
	if actual, err := windows.GetProcessId(previous.wrapper); err != nil || actual != previous.wrapperPID {
		return nil, errWindowsRelayCommunityProcess
	}
	pids, err := windowsRelayCommunityJobPIDs(previous.job)
	if err != nil {
		return nil, err
	}
	const access = windows.PROCESS_QUERY_LIMITED_INFORMATION | windows.SYNCHRONIZE
	opened := make(map[uint32]windows.Handle, len(pids))
	defer func() {
		for _, handle := range opened {
			_ = windows.CloseHandle(handle)
		}
	}()
	var serverPID uint32
	for _, pid := range pids {
		if pid == previous.wrapperPID {
			return nil, errWindowsRelayCommunityProcess
		}
		process, err := windows.OpenProcess(access, false, pid)
		if err != nil || !windowsRelayProcessAlive(process) || !windowsRelayProcessInJob(process, previous.job) {
			if process != 0 {
				_ = windows.CloseHandle(process)
			}
			return nil, errWindowsRelayCommunityProcess
		}
		opened[pid] = process
		if windowsRelayMatchesImage(process, expectedImage) {
			if serverPID != 0 {
				return nil, errWindowsRelayCommunityProcess
			}
			serverPID = pid
		}
	}
	if serverPID == 0 {
		return nil, errWindowsRelayCommunityProcess
	}
	var parentPID uint32
	for pid := range opened {
		if pid != serverPID && windowsRelayJobMemberHasParent(serverPID, pid) &&
			windowsRelayJobMemberHasParent(pid, previous.wrapperPID) {
			if parentPID != 0 {
				return nil, errWindowsRelayCommunityProcess
			}
			parentPID = pid
		}
	}
	if parentPID == 0 {
		return nil, errWindowsRelayCommunityProcess
	}
	pinned := &windowsRelayCommunityProcess{serverPID: serverPID, parentPID: parentPID,
		wrapperPID: previous.wrapperPID, imagePath: expectedImage}
	defer func() {
		if result != nil {
			pinned.close()
		}
	}()
	current := windows.CurrentProcess()
	for _, entry := range []struct {
		source windows.Handle
		target *windows.Handle
		rights uint32
	}{{opened[serverPID], &pinned.server, access}, {opened[parentPID], &pinned.controller, access},
		{previous.wrapper, &pinned.wrapper, access}, {previous.job, &pinned.job, windowsRelayJobQueryAccess}} {
		if err := windows.DuplicateHandle(current, entry.source, current, entry.target, entry.rights, false, 0); err != nil {
			return nil, errWindowsRelayCommunityProcess
		}
	}
	if !pinned.live() || !windowsRelayMatchesImage(pinned.server, expectedImage) {
		return nil, errWindowsRelayCommunityProcess
	}
	return pinned, nil
}

func windowsRelayCommunityServiceIdentity(process windows.Handle, service *windows.SID) bool {
	local, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil || service == nil {
		return false
	}
	var token windows.Token
	if windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token) != nil {
		return false
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	return err == nil && user.User.Sid.Equals(local) && windowsRelayTokenHasServiceSID(token, service)
}

// This production-facing prerequisite requires an authenticated current SCM
// observation and a retained verified installed image. It proves process
// identity only; it does not create an IPC channel or grant Relay authority.
func pinWindowsRelayCommunityProcess(previous *windowsRelayObservedPreviousJob, image *windowsRelayVerifiedImage) (*windowsRelayCommunityProcess, error) {
	if previous == nil || image == nil || image.File == nil || !windowsRelayExistingParkRoot(previous.root) {
		return nil, errWindowsRelayCommunityProcess
	}
	if _, err := localWindowsRelaySystem(); err != nil {
		return nil, errWindowsRelayCommunityProcess
	}
	service, err := windowsRelayParkServiceSID(previous.root)
	if err != nil || !windowsRelayCommunityServiceIdentity(previous.wrapper, service) {
		return nil, errWindowsRelayCommunityProcess
	}
	versionDir := filepath.Dir(image.Name())
	if !validWindowsRelayPlanVersion(filepath.Base(versionDir)) ||
		!strings.EqualFold(filepath.Clean(image.Name()), filepath.Join(previous.root, "opt", "pawtalk-server", filepath.Base(versionDir), "pawtalk-server.exe")) {
		return nil, errWindowsRelayCommunityProcess
	}
	pinned, err := pinWindowsRelayCommunityProcessForImage(previous, image.Name())
	if err != nil {
		return nil, err
	}
	pinned.service = service
	pinned.root = previous.root
	pinned.image = image
	if !pinned.live() {
		pinned.close()
		return nil, errWindowsRelayCommunityProcess
	}
	return pinned, nil
}
