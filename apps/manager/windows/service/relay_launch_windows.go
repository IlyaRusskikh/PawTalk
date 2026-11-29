package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

const windowsRelayBootstrapMagic = "PTRLYW01"
const windowsRelayAttachmentBootstrapMagic = "PTRLYW02"
const windowsRelayFileAllAccess = windows.DELETE | windows.READ_CONTROL | windows.WRITE_DAC | windows.WRITE_OWNER | windows.SYNCHRONIZE | 0x1ff
const windowsRelayDirectoryDeleteChild = 0x0040
const windowsRelayPayloadAccess = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE

var (
	errWindowsRelayServiceConfiguration = errors.New("Windows Relay requires the installed LocalService Server with its service SID enabled")
	errWindowsRelayBootstrap            = errors.New("invalid Windows Relay launch bootstrap")
)

// Query only. Existing installs without a service SID remain valid Community
// installs; this check does not change SCM configuration or their lifecycles.
func verifyWindowsRelaySCMRegistration(root string) error {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(manager)
	name := serviceName("server", root)
	handle, err := windows.OpenService(manager, wide(name), windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return err
	}
	service := &mgr.Service{Name: name, Handle: handle}
	defer service.Close()
	config, err := service.Config()
	if err != nil {
		return err
	}
	return verifyWindowsRelayServiceConfig(config, executable(), root)
}

func verifyWindowsRelayServiceConfig(config mgr.Config, launcher, root string) error {
	args, err := windows.DecomposeCommandLine(config.BinaryPathName)
	if err != nil || len(args) != 4 || !filepath.IsAbs(args[0]) ||
		!strings.EqualFold(filepath.Clean(args[0]), filepath.Clean(launcher)) ||
		args[1] != "--service" || args[2] != "server" || !filepath.IsAbs(args[3]) ||
		!strings.EqualFold(filepath.Clean(args[3]), filepath.Clean(root)) ||
		config.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS ||
		!strings.EqualFold(config.ServiceStartName, `NT AUTHORITY\LocalService`) ||
		(config.SidType != windows.SERVICE_SID_TYPE_UNRESTRICTED && config.SidType != windows.SERVICE_SID_TYPE_RESTRICTED) {
		return errWindowsRelayServiceConfiguration
	}
	return nil
}

type windowsRelaySuspendedChild struct {
	process               windows.ProcessInformation
	provision             windows.Handle
	inheritedManagerValue uint64
	inheritedPayloadValue uint64
	resumed               bool
}

// createWindowsRelaySuspendedChild is a launch primitive, not a qualification
// gate. The caller must verify the artifact, real LocalService token and its
// subsequent-thread policy before use, and authorize durable authority before
// supplying bootstrap material and resuming. token == 0 permits a same-account
// native fixture and does not satisfy the privileged broker's own checks.
func createWindowsRelaySuspendedChild(exe string, command func(readHandle windows.Handle) []string,
	workDir string, environment *uint16, token windows.Token, descriptor *windows.SECURITY_DESCRIPTOR) (*windowsRelaySuspendedChild, error) {
	return createWindowsRelaySuspendedChildWithPayload(exe, command, workDir, environment, token, descriptor, 0, nil)
}

// The qualified launch owner selects and locks the generation directory under
// its filesystem policy before calling this entry. The native launch only
// transfers that already opened capability, never a path or a handle supplied
// by configuration, and keeps the ordinary bootstrap format when absent.
func createWindowsRelaySuspendedChildWithPayload(exe string, command func(readHandle windows.Handle) []string,
	workDir string, environment *uint16, token windows.Token, descriptor *windows.SECURITY_DESCRIPTOR,
	payload windows.Handle, service *windows.SID) (*windowsRelaySuspendedChild, error) {
	if !filepath.IsAbs(exe) || !filepath.IsAbs(workDir) || command == nil || descriptor == nil {
		return nil, errWindowsRelayBootstrap
	}
	if payload != 0 {
		if (token != 0) != (service != nil) || !windowsRelayLaunchPayloadMatches(payload, descriptor, service) {
			return nil, errWindowsRelayBootstrap
		}
		if service != nil {
			groups, err := token.GetTokenGroups()
			if err != nil {
				return nil, errWindowsRelayPeer
			}
			pinned := false
			for _, group := range groups.AllGroups() {
				if group.Sid.Equals(service) && group.Attributes&(windows.SE_GROUP_ENABLED|windows.SE_GROUP_USE_FOR_DENY_ONLY) == windows.SE_GROUP_ENABLED {
					pinned = true
				}
			}
			if !pinned {
				return nil, errWindowsRelayPeer
			}
		}
	}
	if token != 0 {
		system, systemErr := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
		localService, serviceErr := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
		hostUser, hostErr := windows.GetCurrentProcessToken().GetTokenUser()
		serverUser, serverErr := token.GetTokenUser()
		if systemErr != nil || serviceErr != nil || hostErr != nil || serverErr != nil ||
			!hostUser.User.Sid.Equals(system) || !serverUser.User.Sid.Equals(localService) {
			return nil, errWindowsRelayPeer
		}
		if !windowsRelayProcessSecurityMatches(descriptor, system) {
			return nil, errWindowsRelayProcessIsolation
		}
	}
	holder := &windowsRelaySuspendedChild{}
	var read windows.Handle
	inherit := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		InheritHandle: 1, SecurityDescriptor: descriptor}
	if err := windows.CreatePipe(&read, &holder.provision, &inherit, 256); err != nil {
		return nil, err
	}
	defer windows.CloseHandle(read)
	success := false
	defer func() {
		if !success {
			holder.close()
		}
	}()
	if err := windows.SetHandleInformation(holder.provision, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
		return nil, err
	}
	current := windows.CurrentProcess()
	var managerHandle windows.Handle
	if err := windows.DuplicateHandle(current, current, current, &managerHandle,
		windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, true, 0); err != nil {
		return nil, err
	}
	defer windows.CloseHandle(managerHandle)
	attributes, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return nil, err
	}
	defer attributes.Delete()
	handles := []windows.Handle{read, managerHandle}
	if payload != 0 {
		var payloadHandle windows.Handle
		if err := windows.DuplicateHandle(current, payload, current, &payloadHandle, windowsRelayPayloadAccess, true, 0); err != nil {
			return nil, err
		}
		defer windows.CloseHandle(payloadHandle)
		handles = append(handles, payloadHandle)
		holder.inheritedPayloadValue = uint64(payloadHandle)
	}
	if err := attributes.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
		unsafe.Pointer(&handles[0]), uintptr(len(handles))*unsafe.Sizeof(handles[0])); err != nil {
		return nil, err
	}
	startup := windows.StartupInfoEx{ProcThreadAttributeList: attributes.List()}
	startup.Cb = uint32(unsafe.Sizeof(startup))
	security := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: descriptor}
	argv := append([]string{exe}, command(read)...)
	application, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return nil, err
	}
	line, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(argv))
	if err != nil {
		return nil, err
	}
	directory, err := windows.UTF16PtrFromString(workDir)
	if err != nil {
		return nil, err
	}
	flags := uint32(windows.CREATE_SUSPENDED | windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_NO_WINDOW)
	if token == 0 {
		err = windows.CreateProcess(application, line, &security, &security, true, flags,
			environment, directory, &startup.StartupInfo, &holder.process)
	} else {
		err = windows.CreateProcessAsUser(token, application, line, &security, &security, true, flags,
			environment, directory, &startup.StartupInfo, &holder.process)
	}
	if err != nil {
		return nil, err
	}
	holder.inheritedManagerValue = uint64(managerHandle)
	success = true
	return holder, nil
}

func windowsRelayLaunchPayloadMatches(payload windows.Handle, bootstrap *windows.SECURITY_DESCRIPTOR, service *windows.SID) bool {
	kind, err := windows.GetFileType(payload)
	if err != nil || kind != windows.FILE_TYPE_DISK {
		return false
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(payload, &info); err != nil ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != windows.FILE_ATTRIBUTE_DIRECTORY {
		return false
	}
	var filesystem [16]uint16
	if err := windows.GetVolumeInformationByHandle(payload, nil, 0, nil, nil, nil, &filesystem[0], uint32(len(filesystem))); err != nil ||
		windows.UTF16ToString(filesystem[:]) != "NTFS" {
		return false
	}
	var path [32768]uint16
	size, err := windows.GetFinalPathNameByHandle(payload, &path[0], uint32(len(path)), 0)
	if err != nil || size < 7 || size >= uint32(len(path)) || path[5] != ':' || path[6] != '\\' ||
		!strings.HasPrefix(windows.UTF16ToString(path[:size]), `\\?\`) {
		return false
	}
	drive := [4]uint16{path[4], ':', '\\', 0}
	if windows.GetDriveType(&drive[0]) != windows.DRIVE_FIXED {
		return false
	}
	security, err := windows.GetSecurityInfo(payload, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	want, _, err := bootstrap.Owner()
	if err != nil || want == nil {
		return false
	}
	owner, _, err := security.Owner()
	if err != nil || owner == nil || !owner.Equals(want) {
		return false
	}
	flags, _, err := security.Control()
	dacl, _, daclErr := security.DACL()
	if err != nil || flags&windows.SE_DACL_PROTECTED == 0 || daclErr != nil || dacl == nil ||
		dacl.AceCount == 0 || dacl.AceCount > 4 || (service != nil && !strings.HasPrefix(service.String(), "S-1-5-80-")) {
		return false
	}
	var ownerAccess, serviceAccess bool
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(dacl, i, &ace) != nil || ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		switch {
		case sid.Equals(owner):
			ownerAccess = ownerAccess || ace.Mask == windowsRelayFileAllAccess || ace.Mask == windows.GENERIC_ALL
		case service != nil && sid.Equals(service):
			if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE == 0 {
				if ace.Mask&(windows.DELETE|windows.WRITE_DAC|windows.WRITE_OWNER|windows.GENERIC_ALL|windowsRelayDirectoryDeleteChild) != 0 {
					return false
				}
				serviceAccess = true
			}
		default:
			return false
		}
	}
	return ownerAccess && (service == nil || serviceAccess)
}

// Bootstrap is a one-shot private capability. The parent transmits the session
// secret only through the inherited read handle, and makes it readable before
// the suspended child runs.
func (child *windowsRelaySuspendedChild) resume(pipe string, secret [32]byte) error {
	if child.resumed || child.provision == 0 || !strings.HasPrefix(pipe, windowsRelayPipePrefix) || secret == ([32]byte{}) {
		return errWindowsRelayBootstrap
	}
	nonce, err := hex.DecodeString(strings.TrimPrefix(pipe, windowsRelayPipePrefix))
	if err != nil || len(nonce) != 16 || pipe != windowsRelayPipePrefix+hex.EncodeToString(nonce) {
		return errWindowsRelayBootstrap
	}
	var frame [72]byte
	magic, end := windowsRelayBootstrapMagic, 64
	if child.inheritedPayloadValue != 0 {
		magic, end = windowsRelayAttachmentBootstrapMagic, len(frame)
		binary.BigEndian.PutUint64(frame[64:72], child.inheritedPayloadValue)
	}
	copy(frame[:8], magic)
	binary.BigEndian.PutUint64(frame[8:16], child.inheritedManagerValue)
	copy(frame[16:32], nonce)
	copy(frame[32:], secret[:])
	defer clear(frame[:])
	var written uint32
	err = windows.WriteFile(child.provision, frame[:end], &written, nil)
	windows.CloseHandle(child.provision)
	child.provision = 0
	if err != nil {
		return err
	}
	if int(written) != end {
		return fmt.Errorf("%w: short write", errWindowsRelayBootstrap)
	}
	if count, err := windows.ResumeThread(child.process.Thread); err != nil || count != 1 {
		return fmt.Errorf("%w: resume count %d: %v", errWindowsRelayBootstrap, count, err)
	}
	child.resumed = true
	return nil
}

func (child *windowsRelaySuspendedChild) close() {
	if child.provision != 0 {
		windows.CloseHandle(child.provision)
		child.provision = 0
	}
	if child.process.Thread != 0 {
		windows.CloseHandle(child.process.Thread)
		child.process.Thread = 0
	}
	if child.process.Process != 0 {
		if !child.resumed {
			_ = windows.TerminateProcess(child.process.Process, 1)
		}
		windows.CloseHandle(child.process.Process)
		child.process.Process = 0
	}
}
