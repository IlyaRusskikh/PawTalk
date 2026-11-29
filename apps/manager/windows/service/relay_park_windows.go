package main

import (
	"context"
	"encoding/hex"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

const (
	windowsRelayParkArgument = "relay-park-v1"
	windowsRelayParkPrefix   = "\\\\.\\pipe\\PawTalk.Relay.Park."
	windowsRelayParkOffer    = "PTRLPK01"
	windowsRelayParkReady    = "PTRLPK02"
	windowsRelayParkAccess   = 0x00120183
)

var errWindowsRelayPark = errors.New("Windows Relay SCM wrapper parking could not be verified")

func windowsRelayRequestedPark(root string, args []string) (string, error) {
	// SCM supplies the service name before any transient arguments.
	for _, arg := range args {
		if !strings.HasPrefix(strings.ToLower(arg), "relay-park-") {
			continue
		}
		if len(args) != 3 || args[1] != windowsRelayParkArgument ||
			!strings.EqualFold(args[0], serviceName("server", root)) || !windowsRelayParkName(args[2]) {
			return "", errWindowsRelayPark
		}
		return args[2], nil
	}
	return "", nil
}

func windowsRelayParkName(name string) bool {
	nonce, ok := strings.CutPrefix(name, windowsRelayParkPrefix)
	bytes, err := hex.DecodeString(nonce)
	return ok && err == nil && len(bytes) == 16 && hex.EncodeToString(bytes) == nonce
}

func windowsRelayParkFencePath(root string) string {
	return filepath.Join(root, "var", "lib", "pawtalk-manager", "relay-windows-launch.lock")
}

// Older Community installations have no launch fence. An existing fence
// must open as an ordinary single-link file on NTFS or the launch is denied.
func openWindowsRelayCommunityFence(root string) (windows.Handle, error) {
	if err := requireWindowsOrdinaryServerAdmission(root); err != nil {
		return 0, err
	}
	path, err := filepath.Abs(windowsRelayParkFencePath(root))
	if err != nil {
		return 0, err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, errWindowsRelayPark
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var info windows.ByHandleFileInformation
	var fs [16]uint16
	kind, deviceErr := windows.GetFileType(handle)
	if deviceErr != nil || kind != windows.FILE_TYPE_DISK ||
		windows.GetVolumeInformationByHandle(handle, nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))) != nil ||
		windows.UTF16ToString(fs[:]) != "NTFS" || windows.GetFileInformationByHandle(handle, &info) != nil ||
		info.NumberOfLinks != 1 || info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		windows.CloseHandle(handle)
		return 0, errWindowsRelayPark
	}
	return handle, nil
}

func executeWindowsRelayPark(root, name string, requests <-chan svc.ChangeRequest, status chan<- svc.Status,
	park func(context.Context, string, string, func()) error,
) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	parked := make(chan struct{})
	ready := (<-chan struct{})(parked)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = park(ctx, root, name, func() { close(parked) })
	}()
	current := svc.Status{State: svc.StartPending, WaitHint: 30000}
	for {
		select {
		case <-done:
			return false, 1
		case <-ready:
			ready = nil
			select {
			case <-done:
				return false, 1
			default:
			}
			current = svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
			status <- current
		case request, open := <-requests:
			if !open {
				cancel()
				<-done
				return false, 1
			}
			switch request.Cmd {
			case svc.Interrogate:
				status <- current
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 30000}
				cancel()
				<-done
				return false, 0
			}
		}
	}
}

func runWindowsRelayParkWrapper(ctx context.Context, root, name string, onParked func()) error {
	if !windowsRelayParkName(name) || ctx.Err() != nil || onParked == nil {
		return errWindowsRelayPark
	}
	local, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	user, userErr := windows.GetCurrentProcessToken().GetTokenUser()
	service, _, _, serviceErr := windows.LookupSID("", "NT SERVICE\\"+serviceName("server", root))
	if err != nil || userErr != nil || serviceErr != nil || !isWindowsRelayServiceSID(service) ||
		!user.User.Sid.Equals(local) || !windowsRelayTokenHasServiceSID(windows.GetCurrentProcessToken(), service) {
		return errWindowsRelayPark
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	return windowsRelayParkClient(ctx, name, func(pipe windows.Handle) bool {
		return windowsRelayParkPipeSecurity(pipe, system, service)
	}, onParked)
}

func windowsRelayParkPipeSecurity(handle windows.Handle, owner, service *windows.SID) bool {
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	actual, _, err := descriptor.Owner()
	control, _, controlErr := descriptor.Control()
	dacl, _, daclErr := descriptor.DACL()
	if err != nil || actual == nil || !actual.Equals(owner) || controlErr != nil ||
		control&windows.SE_DACL_PROTECTED == 0 || daclErr != nil || dacl == nil || dacl.AceCount != 2 {
		return false
	}
	var expectedOwner, expectedService bool
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(dacl, i, &ace) != nil || ace == nil ||
			ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags != 0 {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.Equals(owner) && (ace.Mask == windowsRelayFileAllAccess || ace.Mask == windows.GENERIC_ALL) {
			expectedOwner = true
		} else if sid.Equals(service) && ace.Mask == windowsRelayParkAccess {
			expectedService = true
		}
	}
	return expectedOwner && expectedService
}

func windowsRelayParkClient(ctx context.Context, name string, qualified func(windows.Handle) bool, onParked func()) error {
	pipe, err := windows.CreateFile(wide(name), windowsRelayParkAccess, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(pipe)
	var hostPID uint32
	if !qualified(pipe) || windows.GetNamedPipeServerProcessId(pipe, &hostPID) != nil ||
		hostPID == 0 || hostPID == windows.GetCurrentProcessId() {
		return errWindowsRelayPark
	}
	mode := uint32(windows.PIPE_READMODE_MESSAGE)
	if err := windows.SetNamedPipeHandleState(pipe, &mode, nil, nil); err != nil {
		return err
	}
	// LocalService cannot open a SYSTEM process handle. The pipe's verified
	// owner and broken-pipe notification provide the lifetime signal.
	transport := &windowsRelayHostPipe{pipe: pipe, process: windows.CurrentProcess()}
	startup, stop := context.WithTimeout(ctx, windowsRelayCallLimit)
	defer stop()
	body := make([]byte, len(windowsRelayParkOffer)+1)
	read, err := transport.overlapped(startup, func(io *windows.Overlapped, count *uint32) error {
		return windows.ReadFile(pipe, body, count, io)
	})
	if err != nil || read != uint32(len(windowsRelayParkOffer)) || string(body[:read]) != windowsRelayParkOffer {
		return errWindowsRelayPark
	}
	ready := []byte(windowsRelayParkReady)
	written, err := transport.overlapped(startup, func(io *windows.Overlapped, count *uint32) error {
		return windows.WriteFile(pipe, ready, count, io)
	})
	runtime.KeepAlive(ready)
	if err != nil || written != uint32(len(ready)) || ctx.Err() != nil {
		return errWindowsRelayPark
	}
	onParked()
	var unexpected [1]byte
	_, _ = transport.overlapped(ctx, func(io *windows.Overlapped, count *uint32) error {
		return windows.ReadFile(pipe, unexpected[:], count, io)
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errWindowsRelayPark
}
