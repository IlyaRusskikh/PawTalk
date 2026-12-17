package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// JOB_OBJECT_QUERY is enough to check membership and read active accounting.
const windowsRelayJobQueryAccess = 0x0004

// The resident Manager uses this observation before changing registration or
// publishing the enrollment fence. The result must be closed when that
// enrollment attempt ends, including on a failed or unverified stop.
func observeRegisteredWindowsRelayJob(ctx context.Context, root string) (*windowsRelayObservedPreviousJob, error) {
	return observeRegisteredWindowsRelayJobWithStage(ctx, root, nil)
}

func observeRegisteredWindowsRelayJobWithStage(ctx context.Context, root string, report func(uint32)) (*windowsRelayObservedPreviousJob, error) {
	mark := func(stage uint32) {
		if report != nil {
			report(stage)
		}
	}
	mark(11)
	root = filepath.Clean(root)
	if !filepath.IsAbs(root) || !windowsRelayExistingParkRoot(root) || ctx.Err() != nil {
		return nil, errWindowsRelayEnrollmentDrain
	}
	system, err := localWindowsRelaySystem()
	if err != nil {
		return nil, err
	}
	owner, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil {
		return nil, err
	}
	launcher := executable()
	mark(12)
	paths, err := pinWindowsRelayLaunchDirectories(filepath.Dir(launcher))
	if err != nil {
		return nil, err
	}
	defer paths.close()
	connection, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, err
	}
	defer windows.CloseServiceHandle(connection)
	name := serviceName("server", root)
	handle, err := windows.OpenService(connection, wide(name), windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return nil, err
	}
	registered := &mgr.Service{Name: name, Handle: handle}
	defer registered.Close()
	mark(13)
	config, err := registered.Config()
	if err != nil || verifyWindowsServerSCMRegistration(config, launcher, root) != nil {
		return nil, errWindowsRelayEnrollmentDrain
	}
	mark(14)
	status, err := registered.Query()
	if err != nil || status.State != svc.Running || status.ProcessId == 0 {
		return nil, errWindowsRelayEnrollmentDrain
	}
	wrapper, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE|windows.PROCESS_DUP_HANDLE,
		false, status.ProcessId)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(wrapper)
	if !windowsRelayMatchesImage(wrapper, launcher) || !windowsRelayProcessAlive(wrapper) {
		return nil, errWindowsRelayEnrollmentDrain
	}
	mark(15)
	var token windows.Token
	if err := windows.OpenProcessToken(wrapper, windows.TOKEN_QUERY, &token); err != nil {
		return nil, err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil || !user.User.Sid.Equals(owner) {
		return nil, errWindowsRelayEnrollmentDrain
	}
	switch config.SidType {
	case windows.SERVICE_SID_TYPE_NONE:
		// The ordinary wrapper can publish its proof before SID enrollment.
	case windows.SERVICE_SID_TYPE_UNRESTRICTED, windows.SERVICE_SID_TYPE_RESTRICTED:
		service, err := windowsRelayParkServiceSID(root)
		if err != nil || !windowsRelayTokenHasServiceSID(token, service) {
			return nil, errWindowsRelayEnrollmentDrain
		}
	default:
		return nil, errWindowsRelayEnrollmentDrain
	}
	mark(16)
	observation, err := readWindowsRelayJobSnapshot(ctx, root, wrapper, owner, system)
	if err != nil {
		return nil, err
	}
	mark(17)
	latest, err := registered.Query()
	currentConfig, configErr := registered.Config()
	if err != nil || latest.State != svc.Running || latest.ProcessId != status.ProcessId ||
		configErr != nil || currentConfig.SidType != config.SidType ||
		verifyWindowsServerSCMRegistration(currentConfig, launcher, root) != nil || !windowsRelayProcessAlive(wrapper) {
		observation.close()
		return nil, errWindowsRelayEnrollmentDrain
	}
	return observation, nil
}

func windowsRelayJobSnapshotPipeMatches(pipe windows.Handle, pid uint32, owner, authorized *windows.SID) bool {
	var actualPID uint32
	if owner == nil || authorized == nil || windows.GetNamedPipeServerProcessId(pipe, &actualPID) != nil || actualPID != pid {
		return false
	}
	descriptor, err := windows.GetSecurityInfo(pipe, windows.SE_KERNEL_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	actualOwner, _, err := descriptor.Owner()
	if err != nil || actualOwner == nil || !actualOwner.Equals(owner) {
		return false
	}
	acl := windowsRelayParkDACL(descriptor, 1)
	if acl == nil {
		return false
	}
	ace, sid := readWindowsRelayParkACE(acl, 0, 0)
	return ace != nil && int(ace.Header.AceSize) == int(unsafe.Offsetof(ace.SidStart))+authorized.Len() &&
		sid.Equals(authorized) && ace.Mask == windowsRelayJobSnapshotAccess
}

// The payload contains handle values in the pinned pipe server process only.
// The client never operates on them directly or grants itself write rights.
func readWindowsRelayJobSnapshot(ctx context.Context, root string, wrapper windows.Handle,
	owner, authorized *windows.SID) (*windowsRelayObservedPreviousJob, error) {
	pid, err := windows.GetProcessId(wrapper)
	if err != nil || pid == 0 || !windowsRelayProcessAlive(wrapper) || ctx.Err() != nil {
		return nil, errWindowsRelayEnrollmentDrain
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	pipe, err := windows.CreateFile(wide(windowsRelayJobSnapshotName(root)), windowsRelayJobSnapshotAccess, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		return nil, errors.Join(errWindowsRelayEnrollmentDrain, err)
	}
	defer windows.CloseHandle(pipe)
	if !windowsRelayJobSnapshotPipeMatches(pipe, pid, owner, authorized) || !windowsRelayProcessAlive(wrapper) {
		return nil, errWindowsRelayEnrollmentDrain
	}
	mode := uint32(windows.PIPE_READMODE_MESSAGE)
	if err := windows.SetNamedPipeHandleState(pipe, &mode, nil, nil); err != nil {
		return nil, errors.Join(errWindowsRelayEnrollmentDrain, err)
	}
	transport := &windowsRelayHostPipe{pipe: pipe, process: wrapper}
	var nonce [windowsRelayJobSnapshotNonceBytes]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	write := func(data []byte) error {
		count, err := transport.write(ctx, data)
		if err != nil || int(count) != len(data) {
			return errors.Join(errWindowsRelayEnrollmentDrain, err)
		}
		return nil
	}
	if err := write(nonce[:]); err != nil {
		return nil, err
	}
	var response [windowsRelayJobSnapshotReplyBytes + 1]byte
	count, err := transport.read(ctx, response[:])
	if err != nil || count != windowsRelayJobSnapshotReplyBytes || !bytes.Equal(response[:windowsRelayJobSnapshotNonceBytes], nonce[:]) || !windowsRelayProcessAlive(wrapper) {
		return nil, errors.Join(errWindowsRelayEnrollmentDrain, err)
	}
	memberPID := binary.BigEndian.Uint32(response[windowsRelayJobSnapshotNonceBytes:])
	rawJob := binary.BigEndian.Uint64(response[windowsRelayJobSnapshotNonceBytes+4:])
	sourceJob := windows.Handle(rawJob)
	if memberPID == 0 || memberPID == pid || sourceJob == 0 || sourceJob == windows.InvalidHandle || uint64(sourceJob) != rawJob {
		return nil, errWindowsRelayEnrollmentDrain
	}
	member, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, memberPID)
	if err != nil {
		return nil, errors.Join(errWindowsRelayEnrollmentDrain, err)
	}
	defer windows.CloseHandle(member)
	var job windows.Handle
	if err := windows.DuplicateHandle(wrapper, sourceJob, windows.CurrentProcess(), &job, windowsRelayJobQueryAccess, false, 0); err != nil {
		return nil, errors.Join(errWindowsRelayEnrollmentDrain, err)
	}
	defer windows.CloseHandle(job)
	previous, err := observeWindowsRelayPreviousJob(root, pid, wrapper, member, job)
	if err != nil {
		return nil, err
	}
	if err := write([]byte{1}); err != nil {
		previous.close()
		return nil, err
	}
	return previous, nil
}
