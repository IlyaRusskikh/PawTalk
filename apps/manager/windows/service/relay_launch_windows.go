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
	resumed               bool
}

// createWindowsRelaySuspendedChild is a launch primitive, not a qualification
// gate. The caller must verify the artifact, real LocalService token and its
// subsequent-thread policy before use, and authorize durable authority before
// supplying bootstrap material and resuming. token == 0 permits a same-account
// native fixture and does not satisfy the privileged broker's own checks.
func createWindowsRelaySuspendedChild(exe string, command func(readHandle windows.Handle) []string,
	workDir string, environment *uint16, token windows.Token, descriptor *windows.SECURITY_DESCRIPTOR) (*windowsRelaySuspendedChild, error) {
	if !filepath.IsAbs(exe) || !filepath.IsAbs(workDir) || command == nil || descriptor == nil {
		return nil, errWindowsRelayBootstrap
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
	handles := [...]windows.Handle{read, managerHandle}
	if err := attributes.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
		unsafe.Pointer(&handles[0]), unsafe.Sizeof(handles)); err != nil {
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
	var frame [64]byte
	copy(frame[:8], windowsRelayBootstrapMagic)
	binary.BigEndian.PutUint64(frame[8:16], child.inheritedManagerValue)
	copy(frame[16:32], nonce)
	copy(frame[32:], secret[:])
	defer clear(frame[:])
	var written uint32
	err = windows.WriteFile(child.provision, frame[:], &written, nil)
	windows.CloseHandle(child.provision)
	child.provision = 0
	if err != nil {
		return err
	}
	if int(written) != len(frame) {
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
