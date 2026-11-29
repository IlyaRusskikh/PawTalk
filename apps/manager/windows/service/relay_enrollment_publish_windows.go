package main

import (
	"errors"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var errWindowsRelayEnrollmentDrain = errors.New("previous Windows Server Job drain could not be verified")
var windowsRelayIsProcessInJob = windows.NewLazySystemDLL("kernel32.dll").NewProc("IsProcessInJob")

// The LocalSystem supervisor must acquire these pinned handles together from
// an authenticated observation of the previous registered wrapper and its Job.
// A stopped SCM status or a newly opened Job cannot establish that provenance.
type windowsRelayObservedPreviousJob struct {
	root       string
	wrapperPID uint32
	wrapper    windows.Handle
	job        windows.Handle
}

// The caller authenticates the SCM wrapper and passes its pinned process, the
// pinned run-server child that it created, and the Job received from that wrapper.
func observeWindowsRelayPreviousJob(root string, wrapperPID uint32, wrapper, member, job windows.Handle) (*windowsRelayObservedPreviousJob, error) {
	if !filepath.IsAbs(root) || wrapperPID == 0 || wrapper == 0 || member == 0 || job == 0 {
		return nil, errWindowsRelayEnrollmentDrain
	}
	actualWrapper, wrapperErr := windows.GetProcessId(wrapper)
	memberPID, memberErr := windows.GetProcessId(member)
	if wrapperErr != nil || memberErr != nil || actualWrapper != wrapperPID || memberPID == 0 || memberPID == wrapperPID ||
		!windowsRelayProcessAlive(wrapper) || !windowsRelayProcessAlive(member) ||
		!windowsRelayJobMemberHasParent(memberPID, wrapperPID) {
		return nil, errWindowsRelayEnrollmentDrain
	}
	var assigned int32
	ok, _, _ := windowsRelayIsProcessInJob.Call(uintptr(member), uintptr(job), uintptr(unsafe.Pointer(&assigned)))
	if ok == 0 || assigned == 0 || !windowsRelayProcessAlive(member) || !windowsRelayProcessAlive(wrapper) {
		return nil, errWindowsRelayEnrollmentDrain
	}
	previous := &windowsRelayObservedPreviousJob{root: filepath.Clean(root), wrapperPID: wrapperPID}
	current := windows.CurrentProcess()
	if err := windows.DuplicateHandle(current, wrapper, current, &previous.wrapper, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return nil, errors.Join(errWindowsRelayEnrollmentDrain, err)
	}
	if err := windows.DuplicateHandle(current, job, current, &previous.job, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		previous.close()
		return nil, errors.Join(errWindowsRelayEnrollmentDrain, err)
	}
	return previous, nil
}

func windowsRelayJobMemberHasParent(pid, parent uint32) bool {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err := windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		if entry.ProcessID == pid {
			return entry.ParentProcessID == parent
		}
	}
	return false
}

func (previous *windowsRelayObservedPreviousJob) close() {
	if previous.wrapper != 0 {
		windows.CloseHandle(previous.wrapper)
		previous.wrapper = 0
	}
	if previous.job != 0 {
		windows.CloseHandle(previous.job)
		previous.job = 0
	}
}

func (previous *windowsRelayObservedPreviousJob) requireDrained(root string) error {
	if previous == nil || !strings.EqualFold(previous.root, root) ||
		previous.wrapperPID == 0 || previous.wrapper == 0 || previous.job == 0 {
		return errWindowsRelayEnrollmentDrain
	}
	pid, err := windows.GetProcessId(previous.wrapper)
	if err != nil || pid != previous.wrapperPID {
		return errWindowsRelayEnrollmentDrain
	}
	state, err := windows.WaitForSingleObject(previous.wrapper, 0)
	if err != nil || state != windows.WAIT_OBJECT_0 {
		return errWindowsRelayEnrollmentDrain
	}
	active, err := windowsServerJobActiveProcesses(previous.job)
	if err != nil || active != 0 {
		return errWindowsRelayEnrollmentDrain
	}
	return nil
}

type windowsRelayEnrollmentPublisher struct {
	root           string
	owner, service *windows.SID
	directories    windowsRelayLaunchDirectories
}

func pinWindowsRelayEnrollmentPublisher(root string) (*windowsRelayEnrollmentPublisher, error) {
	system, err := localWindowsRelaySystem()
	if err != nil {
		return nil, err
	}
	root = filepath.Clean(root)
	directories, err := pinWindowsRelayLaunchDirectories(filepath.Dir(windowsRelayEnrollmentPath(root)))
	if err != nil {
		return nil, err
	}
	if !windowsRelayExistingParkRoot(root) {
		directories.close()
		return nil, errWindowsRelayEnrollmentInvalid
	}
	service, err := windowsRelayParkServiceSID(root)
	if err != nil {
		directories.close()
		return nil, err
	}
	return &windowsRelayEnrollmentPublisher{root: root, owner: system, service: service, directories: directories}, nil
}

// The caller holds the current authorized enrollment intent and registration
// interlock while publishing the deny record and performing the transition.
func publishWindowsRelayEnrollmentMarker(root string, requireCurrent func() bool) error {
	publisher, err := pinWindowsRelayEnrollmentPublisher(root)
	if err != nil {
		return err
	}
	defer publisher.directories.close()
	return publisher.publishMarker(requireCurrent)
}

func publishWindowsRelayFirstLaunchFence(root string, previous *windowsRelayObservedPreviousJob, requireCurrent func() bool) error {
	publisher, err := pinWindowsRelayEnrollmentPublisher(root)
	if err != nil {
		return err
	}
	defer publisher.directories.close()
	return publisher.publishFirstFence(previous, requireCurrent)
}

func (publisher *windowsRelayEnrollmentPublisher) publishMarker(requireCurrent func() bool) error {
	return publisher.create(windowsRelayEnrollmentPath(publisher.root), windowsRelayEnrollmentRecord, requireCurrent)
}

func (publisher *windowsRelayEnrollmentPublisher) publishFirstFence(previous *windowsRelayObservedPreviousJob, requireCurrent func() bool) error {
	if err := previous.requireDrained(publisher.root); err != nil {
		return err
	}
	if requireCurrent == nil || !requireCurrent() {
		return errWindowsRelayEnrollmentInvalid
	}
	marker, err := openWindowsRelayEnrollmentLease(publisher.root, publisher.owner, publisher.service)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(marker)
	return publisher.create(windowsRelayParkFencePath(publisher.root), "", func() bool {
		return requireCurrent() && previous.requireDrained(publisher.root) == nil
	})
}

// CREATE_NEW keeps recovery from replacing an existing record. A failure
// after creation leaves the file for inspection by the enrollment recovery
// path. A partial marker denies ordinary Server startup.
func (publisher *windowsRelayEnrollmentPublisher) create(path, body string, requireCurrent func() bool) (result error) {
	descriptor, err := windows.SecurityDescriptorFromString("O:" + publisher.owner.String() +
		"D:P(A;;FA;;;" + publisher.owner.String() + ")(A;;FR;;;" + publisher.service.String() + ")")
	if err != nil {
		return err
	}
	security := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	if requireCurrent == nil || !requireCurrent() {
		return errWindowsRelayEnrollmentInvalid
	}
	handle, err := windows.CreateFile(wide(path), windows.GENERIC_READ|windows.GENERIC_WRITE, 0, &security, windows.CREATE_NEW,
		windows.FILE_FLAG_WRITE_THROUGH|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, windows.CloseHandle(handle)) }()
	kind, err := windows.GetFileType(handle)
	var fs [16]uint16
	_, exact := windowsRelayFinalLaunchPath(handle, path, false)
	if err != nil || kind != windows.FILE_TYPE_DISK || !exact ||
		windows.GetVolumeInformationByHandle(handle, nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))) != nil ||
		windows.UTF16ToString(fs[:]) != "NTFS" || !windowsRelaySCMFenceSecurity(handle, publisher.owner, publisher.service) {
		return errWindowsRelayEnrollmentInvalid
	}
	if body != "" {
		var written uint32
		if err := windows.WriteFile(handle, []byte(body), &written, nil); err != nil || written != uint32(len(body)) {
			return errors.Join(errWindowsRelayEnrollmentInvalid, err)
		}
	}
	if err := windows.FlushFileBuffers(handle); err != nil {
		return err
	}
	if !requireCurrent() {
		return errWindowsRelayEnrollmentInvalid
	}
	return nil
}
