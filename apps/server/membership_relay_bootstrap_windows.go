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
const relayWindowsAttachmentBootstrapMagic = "PTRLYW02"
const relayWindowsPayloadAccess = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE
const relayWindowsFileAccessInformation = 8

var relayWindowsGetHandleInformation = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetHandleInformation")

type relayWindowsBootstrap struct {
	pipe    string
	manager windows.Handle
	payload windows.Handle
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
	if bootstrap.payload != 0 {
		defer windows.CloseHandle(bootstrap.payload)
	}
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
	var wire [73]byte
	defer clear(wire[:])
	n, err := io.ReadFull(source, wire[:])
	if err != io.ErrUnexpectedEOF || (n != 64 || string(wire[:8]) != relayWindowsBootstrapMagic) &&
		(n != 72 || string(wire[:8]) != relayWindowsAttachmentBootstrapMagic) {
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
	if n == 72 {
		value := binary.BigEndian.Uint64(wire[64:72])
		bootstrap.payload = windows.Handle(value)
		if uint64(bootstrap.payload) != value || bootstrap.payload == inherited ||
			bootstrap.payload == bootstrap.manager || !takeWindowsRelayPayload(bootstrap.payload, owner) {
			windows.CloseHandle(bootstrap.manager)
			return denied, errRelayHostObservationDenied
		}
	}
	return bootstrap, nil
}

func takeWindowsRelayPayload(payload windows.Handle, owner *windows.SID) bool {
	if payload == 0 || payload == windows.InvalidHandle || !relayWindowsHandleInherited(payload) {
		return false
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(payload, &info); err != nil ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != windows.FILE_ATTRIBUTE_DIRECTORY {
		return false
	}
	descriptor, err := windows.GetSecurityInfo(payload, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	actual, _, err := descriptor.Owner()
	if err != nil || actual == nil || !actual.Equals(owner) {
		return false
	}
	// FileAccessInformation reports the actual handle's granted mask, which
	// can be wider than the directory DACL would grant to a newly opened handle.
	var granted uint32
	if err := windows.NtQueryInformationFile(payload, &windows.IO_STATUS_BLOCK{},
		(*byte)(unsafe.Pointer(&granted)), uint32(unsafe.Sizeof(granted)), relayWindowsFileAccessInformation); err != nil ||
		granted != relayWindowsPayloadAccess {
		return false
	}
	return windows.SetHandleInformation(payload, windows.HANDLE_FLAG_INHERIT, 0) == nil
}
