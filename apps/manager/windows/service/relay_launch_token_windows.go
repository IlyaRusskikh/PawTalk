package main

import (
	"errors"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var errWindowsRelayThreadIsolation = errors.New("Windows Relay Server token does not isolate default thread access")

type windowsTokenDefaultDACL struct {
	acl *windows.ACL
}

// Later threads can inherit the token's default DACL. Its Owner Rights ACE
// removes the implicit WRITE_DAC of the owner, which can otherwise be the
// shared LocalService account even when its SID is absent from the DACL.
func verifyWindowsRelayThreadDefaults(token windows.Token, service, system *windows.SID) error {
	ownerRights, err := windows.CreateWellKnownSid(windows.WinCreatorOwnerRightsSid)
	if err != nil {
		return errWindowsRelayThreadIsolation
	}
	var needed uint32
	if err := windows.GetTokenInformation(token, windows.TokenDefaultDacl, nil, 0, &needed); !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) ||
		needed < uint32(unsafe.Sizeof(windowsTokenDefaultDACL{})) || needed > 65536 {
		return errWindowsRelayThreadIsolation
	}
	data := make([]byte, needed)
	if err := windows.GetTokenInformation(token, windows.TokenDefaultDacl, &data[0], needed, &needed); err != nil {
		return errWindowsRelayThreadIsolation
	}
	acl := (*windowsTokenDefaultDACL)(unsafe.Pointer(&data[0])).acl
	valid := windowsRelayThreadACLMatches(acl, service, system, ownerRights)
	runtime.KeepAlive(data)
	if !valid {
		return errWindowsRelayThreadIsolation
	}
	return nil
}

func windowsRelayThreadACLMatches(acl *windows.ACL, service, system, ownerRights *windows.SID) bool {
	if acl == nil || acl.AceCount != 3 {
		return false
	}
	// A token DACL is used for different kernel object types. The generic
	// mask is mapped for each object, unlike a pre-mapped thread-only mask.
	var systemAccess, serviceAccess, limitedOwner bool
	for index := uint32(0); index < uint32(acl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, index, &ace) != nil || ace == nil ||
			ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags != 0 {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		switch {
		case sid.Equals(system) && ace.Mask == windows.GENERIC_ALL:
			systemAccess = true
		case sid.Equals(service) && ace.Mask == windows.GENERIC_ALL:
			serviceAccess = true
		case sid.Equals(ownerRights) && ace.Mask == windows.READ_CONTROL:
			limitedOwner = true
		default:
			return false
		}
	}
	return systemAccess && serviceAccess && limitedOwner
}
