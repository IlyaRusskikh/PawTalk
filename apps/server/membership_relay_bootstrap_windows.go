package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

const relayWindowsBootstrapMagic = "PTRLYW01"

var relayWindowsGetHandleInformation = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetHandleInformation")

type relayWindowsBootstrap struct {
	pipe    string
	manager windows.Handle
	secret  [32]byte
}

func relayWindowsHandleInherited(handle windows.Handle) bool {
	var flags uint32
	ok, _, _ := relayWindowsGetHandleInformation.Call(uintptr(handle), uintptr(unsafe.Pointer(&flags)))
	return ok != 0 && flags&windows.HANDLE_FLAG_INHERIT != 0
}

// Only the trusted Windows launch path may call this entry. The ordinary
// Server entry does not accept any bootstrap handle from args or environment.
func verifyInheritedWindowsRelayStartup(ctx context.Context, store *membershipStore, binding relayHostBinding,
	operation string, inherited windows.Handle) error {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return errRelayHostObservationDenied
	}
	bootstrap, err := readWindowsRelayBootstrap(inherited, system)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(bootstrap.manager)
	defer clear(bootstrap.secret[:])
	return verifyPinnedWindowsRelayStartup(ctx, store, binding, operation, bootstrap.pipe, bootstrap.manager, bootstrap.secret)
}

func readWindowsRelayBootstrap(inherited windows.Handle, owner *windows.SID) (relayWindowsBootstrap, error) {
	denied := relayWindowsBootstrap{}
	if inherited == 0 || inherited == windows.InvalidHandle || owner == nil {
		return denied, errRelayHostObservationDenied
	}
	sourceType, err := windows.GetFileType(inherited)
	if err != nil || sourceType != windows.FILE_TYPE_PIPE ||
		!relayWindowsHandleInherited(inherited) {
		return denied, errRelayHostObservationDenied
	}
	descriptor, err := windows.GetSecurityInfo(inherited, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return denied, errRelayHostObservationDenied
	}
	actual, _, err := descriptor.Owner()
	if err != nil || actual == nil || !actual.Equals(owner) ||
		windows.SetHandleInformation(inherited, windows.HANDLE_FLAG_INHERIT, 0) != nil {
		return denied, errRelayHostObservationDenied
	}
	source := os.NewFile(uintptr(inherited), "Relay launch bootstrap")
	defer source.Close()
	var wire [65]byte
	defer clear(wire[:])
	if n, err := io.ReadFull(source, wire[:]); n != 64 || err != io.ErrUnexpectedEOF ||
		string(wire[:8]) != relayWindowsBootstrapMagic {
		return denied, errRelayHostObservationDenied
	}
	handle := binary.BigEndian.Uint64(wire[8:16])
	bootstrap := relayWindowsBootstrap{
		pipe: relayWindowsPipePrefix + hex.EncodeToString(wire[16:32]), manager: windows.Handle(handle),
		secret: [32]byte(wire[32:64]),
	}
	if uint64(bootstrap.manager) != handle || bootstrap.manager == 0 || bootstrap.manager == windows.InvalidHandle ||
		bootstrap.manager == inherited || bootstrap.secret == ([32]byte{}) {
		return denied, errRelayHostObservationDenied
	}
	pid, err := windows.GetProcessId(bootstrap.manager)
	if err != nil || pid <= 1 || !relayWindowsHandleInherited(bootstrap.manager) ||
		windows.SetHandleInformation(bootstrap.manager, windows.HANDLE_FLAG_INHERIT, 0) != nil {
		return denied, errRelayHostObservationDenied
	}
	return bootstrap, nil
}
