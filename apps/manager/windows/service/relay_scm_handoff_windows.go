package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

var errWindowsRelayRestoreStartType = errors.New("restore Relay Server startup type")

type windowsRelayParkedSource struct {
	root       string
	pid        uint32
	server     windows.Handle
	pipe       windows.Handle
	fence      windows.Handle
	cancel     context.CancelFunc
	done       chan struct{}
	ready      atomic.Bool
	claimed    atomic.Bool
	registered *mgr.Service
	closeOnce  sync.Once
	closeErr   error
}

func (source *windowsRelayParkedSource) alive() bool {
	return source != nil && source.ready.Load() && windowsRelayProcessAlive(source.server) && source.ready.Load()
}

// The owner closes the parked source after joining the managed child.
func (source *windowsRelayParkedSource) close() error {
	source.closeOnce.Do(func() {
		source.ready.Store(false)
		source.cancel()
		<-source.done
		source.closeErr = finishWindowsRelayPark(source.registered, source.server, source.pipe, source.fence)
	})
	return source.closeErr
}

func finishWindowsRelayPark(registered *mgr.Service, process, pipe, fence windows.Handle) error {
	var result error
	if registered != nil && process != 0 && windowsRelayProcessAlive(process) {
		state, err := registered.Query()
		pid, pidErr := windows.GetProcessId(process)
		if err == nil && pidErr == nil && state.ProcessId == pid && state.State == svc.Running {
			_, result = registered.Control(svc.Stop)
			if errors.Is(result, windows.ERROR_SERVICE_NOT_ACTIVE) {
				result = nil
			}
		}
	}
	if pipe != 0 {
		windows.CloseHandle(pipe)
	}
	if process != 0 {
		result = errors.Join(result, (&serviceProcess{handle: process}).wait(10*time.Second))
		windows.CloseHandle(process)
	}
	if registered != nil {
		result = errors.Join(result, registered.Close())
	}
	if fence != 0 {
		windows.CloseHandle(fence)
	}
	return result
}

func localWindowsRelaySystem() (*windows.SID, error) {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	user, userErr := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || userErr != nil || !user.User.Sid.Equals(system) {
		return nil, errWindowsRelayPark
	}
	return system, nil
}

func windowsRelayParkServiceSID(root string) (*windows.SID, error) {
	service, _, _, err := windows.LookupSID("", "NT SERVICE\\"+serviceName("server", root))
	if err != nil || !isWindowsRelayServiceSID(service) {
		return nil, errWindowsRelayPark
	}
	return service, nil
}

type windowsRelayParkSCM interface {
	Config() (mgr.Config, error)
	Query() (svc.Status, error)
	Start(...string) error
	setSIDType(uint32) error
	setStartType(uint32) error
}

type windowsRelayParkService struct{ *mgr.Service }

func (service windowsRelayParkService) setSIDType(kind uint32) error {
	return windows.ChangeServiceConfig2(service.Handle, windows.SERVICE_CONFIG_SERVICE_SID_INFO, (*byte)(unsafe.Pointer(&kind)))
}

func (service windowsRelayParkService) setStartType(kind uint32) error {
	return windows.ChangeServiceConfig(service.Handle, windows.SERVICE_NO_CHANGE, kind, windows.SERVICE_NO_CHANGE,
		nil, nil, nil, nil, nil, nil, nil)
}

func stoppedWindowsRelayParkConfig(service windowsRelayParkSCM, launcher, root string) (mgr.Config, error) {
	config, err := service.Config()
	if err != nil {
		return config, err
	}
	qualified := config
	if qualified.SidType == windows.SERVICE_SID_TYPE_NONE {
		qualified.SidType = windows.SERVICE_SID_TYPE_UNRESTRICTED
	}
	if err := verifyWindowsRelayServiceConfig(qualified, launcher, root); err != nil {
		return config, err
	}
	switch config.StartType {
	case windows.SERVICE_DISABLED, windows.SERVICE_DEMAND_START, windows.SERVICE_AUTO_START:
	default:
		return config, errWindowsRelayPark
	}
	state, err := service.Query()
	if err != nil {
		return config, err
	}
	if state.State != svc.Stopped || state.ProcessId != 0 {
		return config, errWindowsRelayPark
	}
	return config, nil
}

// Only a disabled registration needs a temporary startup-type change.
// Restore it immediately after Start, before proceeding to use the parked
// process, and on every earlier exit. No ImagePath or recovery settings change.
func startWindowsRelayParkedService(ctx context.Context, service windowsRelayParkSCM, launcher, root, address string) (started bool, result error) {
	if !windowsRelayParkName(address) || ctx.Err() != nil {
		return false, errWindowsRelayPark
	}
	config, err := stoppedWindowsRelayParkConfig(service, launcher, root)
	if err != nil {
		return false, err
	}
	originalStartType := config.StartType
	if config.SidType == windows.SERVICE_SID_TYPE_NONE {
		if err := service.setSIDType(windows.SERVICE_SID_TYPE_UNRESTRICTED); err != nil {
			return false, err
		}
		config, err = stoppedWindowsRelayParkConfig(service, launcher, root)
		if err != nil {
			return false, err
		}
		if config.SidType != windows.SERVICE_SID_TYPE_UNRESTRICTED || config.StartType != originalStartType {
			return false, errWindowsRelayPark
		}
	}
	expectedStartType := originalStartType
	if originalStartType == windows.SERVICE_DISABLED {
		expectedStartType = windows.SERVICE_DEMAND_START
		defer func() {
			if err := restoreWindowsRelayDisabledStart(service, launcher, root); err != nil {
				result = errors.Join(result, fmt.Errorf("%w: %w", errWindowsRelayRestoreStartType, err))
			}
		}()
		if err := service.setStartType(expectedStartType); err != nil {
			return false, err
		}
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	latest, err := stoppedWindowsRelayParkConfig(service, launcher, root)
	if err != nil {
		return false, err
	}
	if latest.SidType != config.SidType || latest.StartType != expectedStartType || ctx.Err() != nil {
		return false, errWindowsRelayPark
	}
	err = service.Start(windowsRelayParkArgument, address)
	return err == nil, err
}

func restoreWindowsRelayDisabledStart(service windowsRelayParkSCM, launcher, root string) error {
	config, err := service.Config()
	if err != nil {
		return err
	}
	if err := verifyWindowsRelayServiceConfig(config, launcher, root); err != nil {
		return err
	}
	if config.StartType == windows.SERVICE_DISABLED {
		return nil
	}
	if config.StartType != windows.SERVICE_DEMAND_START {
		return errWindowsRelayPark
	}
	if err := service.setStartType(windows.SERVICE_DISABLED); err != nil {
		return err
	}
	config, err = service.Config()
	if err != nil {
		return err
	}
	if config.StartType != windows.SERVICE_DISABLED {
		return errWindowsRelayPark
	}
	return verifyWindowsRelayServiceConfig(config, launcher, root)
}

func parkWindowsRelaySCMSource(ctx context.Context, root string) (parked *windowsRelayParkedSource, result error) {
	root = filepath.Clean(root)
	if !filepath.IsAbs(root) || ctx.Err() != nil || !windowsRelayExistingParkRoot(root) {
		return nil, errWindowsRelayPark
	}
	system, err := localWindowsRelaySystem()
	if err != nil {
		return nil, err
	}
	service, err := windowsRelayParkServiceSID(root)
	if err != nil {
		return nil, err
	}
	fence, err := openWindowsRelaySCMFence(root, system, service)
	if err != nil {
		return nil, err
	}
	var registered *mgr.Service
	var process, pipe windows.Handle
	launcher := executable()
	defer func() {
		if parked == nil {
			if registered != nil && errors.Is(result, errWindowsRelayRestoreStartType) {
				result = errors.Join(result, restoreWindowsRelayDisabledStart(windowsRelayParkService{registered}, launcher, root))
			}
			result = errors.Join(result, finishWindowsRelayPark(registered, process, pipe, fence))
		}
	}()
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, err
	}
	defer windows.CloseServiceHandle(scm)
	name := serviceName("server", root)
	handle, err := windows.OpenService(scm, wide(name), windows.SERVICE_QUERY_CONFIG|windows.SERVICE_CHANGE_CONFIG|
		windows.SERVICE_QUERY_STATUS|windows.SERVICE_START|windows.SERVICE_STOP)
	if err != nil {
		return nil, err
	}
	registered = &mgr.Service{Name: name, Handle: handle}
	address, channel, err := newWindowsRelayParkPipe(service)
	if err != nil {
		return nil, err
	}
	pipe = channel
	started, startErr := startWindowsRelayParkedService(ctx, windowsRelayParkService{registered}, launcher, root, address)
	if !started {
		return nil, startErr
	}
	startup, stop := context.WithTimeout(ctx, 8*time.Second)
	defer stop()
	process, err = pinWindowsRelayParkedProcess(startup, registered, launcher, service)
	if startErr != nil {
		// The start itself succeeded. Keep the fence and exact handle
		// through cleanup even if restoring the startup type failed.
		return nil, errors.Join(startErr, err)
	}
	if err != nil {
		return nil, err
	}
	parked, err = acceptWindowsRelayPark(startup, ctx, root, process, pipe, fence)
	if err != nil {
		return nil, err
	}
	parked.registered = registered
	return parked, nil
}

func windowsRelayExistingParkRoot(root string) bool {
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil || !strings.EqualFold(filepath.Dir(root), programData) {
		return false
	}
	for path := filepath.Dir(windowsRelayParkFencePath(root)); ; path = filepath.Dir(path) {
		attributes, err := windows.GetFileAttributes(wide(path))
		if err != nil || attributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != windows.FILE_ATTRIBUTE_DIRECTORY {
			return false
		}
		if strings.EqualFold(path, programData) {
			return true
		}
		if !windowsRelayReadOnlyParkDirectory(path) {
			return false
		}
	}
}

func windowsRelayReadOnlyParkDirectory(path string) bool {
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil || (!owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) &&
		!owner.IsWellKnown(windows.WinLocalSystemSid)) {
		return false
	}
	dacl := windowsRelayParkDACL(descriptor, 3)
	if dacl == nil {
		return false
	}
	var admin, system, local bool
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		ace, sid := readWindowsRelayParkACE(dacl, i, windows.CONTAINER_INHERIT_ACE|windows.OBJECT_INHERIT_ACE)
		if ace == nil {
			return false
		}
		switch {
		case sid.IsWellKnown(windows.WinBuiltinAdministratorsSid):
			admin = ace.Mask == windowsRelayFileAllAccess || ace.Mask == windows.GENERIC_ALL
		case sid.IsWellKnown(windows.WinLocalSystemSid):
			system = ace.Mask == windowsRelayFileAllAccess || ace.Mask == windows.GENERIC_ALL
		case sid.IsWellKnown(windows.WinLocalServiceSid):
			local = ace.Mask == windows.FILE_GENERIC_READ|windows.FILE_GENERIC_EXECUTE ||
				ace.Mask == windows.GENERIC_READ|windows.GENERIC_EXECUTE
		default:
			return false
		}
	}
	return admin && system && local
}

func windowsRelayParkDACL(descriptor *windows.SECURITY_DESCRIPTOR, count uint16) *windows.ACL {
	control, _, err := descriptor.Control()
	dacl, _, daclErr := descriptor.DACL()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 || daclErr != nil || dacl == nil || dacl.AceCount != count {
		return nil
	}
	return dacl
}

func readWindowsRelayParkACE(dacl *windows.ACL, index uint32, flags byte) (*windows.ACCESS_ALLOWED_ACE, *windows.SID) {
	var ace *windows.ACCESS_ALLOWED_ACE
	if windows.GetAce(dacl, index, &ace) != nil || ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
		ace.Header.AceFlags != flags {
		return nil, nil
	}
	return ace, (*windows.SID)(unsafe.Pointer(&ace.SidStart))
}

func openWindowsRelaySCMFence(root string, system, service *windows.SID) (windows.Handle, error) {
	path := windowsRelayParkFencePath(root)
	if !filepath.IsAbs(path) || system == nil || service == nil {
		return 0, errWindowsRelayPark
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, errWindowsRelayPark
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, err
	}
	var info windows.ByHandleFileInformation
	var fs [16]uint16
	kind, deviceErr := windows.GetFileType(handle)
	if deviceErr != nil || kind != windows.FILE_TYPE_DISK ||
		windows.GetVolumeInformationByHandle(handle, nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))) != nil ||
		windows.UTF16ToString(fs[:]) != "NTFS" || windows.GetFileInformationByHandle(handle, &info) != nil ||
		info.NumberOfLinks != 1 || info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
		!windowsRelaySCMFenceSecurity(handle, system, service) {
		windows.CloseHandle(handle)
		return 0, errWindowsRelayPark
	}
	return handle, nil
}

func windowsRelaySCMFenceSecurity(handle windows.Handle, system, service *windows.SID) bool {
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil || !owner.Equals(system) {
		return false
	}
	dacl := windowsRelayParkDACL(descriptor, 2)
	if dacl == nil {
		return false
	}
	var ownerAllowed, serviceAllowed bool
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		ace, sid := readWindowsRelayParkACE(dacl, i, 0)
		if ace == nil {
			return false
		}
		if sid.Equals(system) {
			ownerAllowed = ace.Mask == windowsRelayFileAllAccess || ace.Mask == windows.GENERIC_ALL
		} else if sid.Equals(service) {
			serviceAllowed = ace.Mask == windows.FILE_GENERIC_READ
		}
	}
	return ownerAllowed && serviceAllowed
}

func duplicateWindowsRelayParkFence(fence, child windows.Handle) error {
	if fence == 0 || !windowsRelayProcessAlive(child) {
		return errWindowsRelayPark
	}
	// A separate copy keeps the exclusive fence held until the real
	// child process exits, even if its launcher is terminated.
	var copied windows.Handle
	if err := windows.DuplicateHandle(windows.CurrentProcess(), fence, child, &copied, 0, false,
		windows.DUPLICATE_SAME_ACCESS); err != nil || copied == 0 {
		return errWindowsRelayPark
	}
	return nil
}

func newWindowsRelayParkPipe(service *windows.SID) (string, windows.Handle, error) {
	descriptor, err := windows.SecurityDescriptorFromString("O:SYD:P(A;;GA;;;SY)(A;;0x00120183;;;" + service.String() + ")")
	if err != nil {
		return "", 0, err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", 0, err
	}
	name := windowsRelayParkPrefix + hex.EncodeToString(nonce[:])
	security := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	pipe, err := windows.CreateNamedPipe(wide(name),
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE|windows.FILE_FLAG_OVERLAPPED,
		windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 16, 16, 1000, &security)
	return name, pipe, err
}

func pinWindowsRelayParkedProcess(ctx context.Context, registered *mgr.Service, launcher string, service *windows.SID) (windows.Handle, error) {
	local, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil {
		return 0, err
	}
	tick := time.NewTicker(35 * time.Millisecond)
	defer tick.Stop()
	for ctx.Err() == nil {
		state, err := registered.Query()
		if err != nil || (state.State != svc.StartPending && state.State != svc.Running) {
			return 0, errWindowsRelayPark
		}
		if state.ProcessId != 0 {
			process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, state.ProcessId)
			if err != nil {
				return 0, err
			}
			latest, err := registered.Query()
			if err != nil || latest.ProcessId != state.ProcessId || (latest.State != svc.StartPending && latest.State != svc.Running) ||
				!windowsRelayMatchesImage(process, launcher) || !windowsRelayProcessAlive(process) {
				windows.CloseHandle(process)
				return 0, errWindowsRelayPark
			}
			var token windows.Token
			if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token); err != nil {
				windows.CloseHandle(process)
				return 0, err
			}
			user, err := token.GetTokenUser()
			valid := err == nil && user.User.Sid.Equals(local) && windowsRelayTokenHasServiceSID(token, service)
			token.Close()
			if !valid || !windowsRelayProcessAlive(process) {
				windows.CloseHandle(process)
				return 0, errWindowsRelayPark
			}
			return process, nil
		}
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}
	return 0, ctx.Err()
}

func acceptWindowsRelayPark(startup, lifetime context.Context, root string, process, pipe, fence windows.Handle) (*windowsRelayParkedSource, error) {
	pid, err := windows.GetProcessId(process)
	if err != nil || pid == 0 || fence == 0 || lifetime.Err() != nil {
		return nil, errWindowsRelayPark
	}
	transport := &windowsRelayHostPipe{pipe: pipe, process: process, pid: pid}
	if _, err := transport.overlapped(startup, func(io *windows.Overlapped, _ *uint32) error {
		err := windows.ConnectNamedPipe(pipe, io)
		if errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			return nil
		}
		return err
	}); err != nil || !transport.matchesPeer() {
		return nil, errWindowsRelayPark
	}
	offer := []byte(windowsRelayParkOffer)
	written, err := transport.overlapped(startup, func(io *windows.Overlapped, count *uint32) error {
		return windows.WriteFile(pipe, offer, count, io)
	})
	runtime.KeepAlive(offer)
	if err != nil || written != uint32(len(offer)) {
		return nil, errWindowsRelayPark
	}
	body := make([]byte, len(windowsRelayParkReady)+1)
	read, err := transport.overlapped(startup, func(io *windows.Overlapped, count *uint32) error {
		return windows.ReadFile(pipe, body, count, io)
	})
	if err != nil || read != uint32(len(windowsRelayParkReady)) || string(body[:read]) != windowsRelayParkReady ||
		!transport.matchesPeer() || lifetime.Err() != nil {
		return nil, errWindowsRelayPark
	}
	watch, cancel := context.WithCancel(lifetime)
	source := &windowsRelayParkedSource{root: root, pid: pid, pipe: pipe, server: process, fence: fence,
		cancel: cancel, done: make(chan struct{})}
	source.ready.Store(true)
	go func() {
		var unexpected [1]byte
		_, _ = transport.overlapped(watch, func(io *windows.Overlapped, count *uint32) error {
			return windows.ReadFile(pipe, unexpected[:], count, io)
		})
		source.ready.Store(false)
		close(source.done)
	}()
	return source, nil
}
