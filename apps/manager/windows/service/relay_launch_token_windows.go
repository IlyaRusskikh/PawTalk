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

func isWindowsRelayServiceSID(sid *windows.SID) bool {
	// An individual NT SERVICE SID has RID 80 plus five account-specific RIDs.
	const serviceSIDBaseRID = 80
	return sid != nil && sid.IsValid() && sid.IdentifierAuthority() == windows.SECURITY_NT_AUTHORITY &&
		sid.SubAuthorityCount() == 6 && sid.SubAuthority(0) == serviceSIDBaseRID
}

// Prepare a private primary token for the suspended child. The SCM service's
// own token keeps its original defaults for Community and ordinary operations.
func prepareWindowsRelayPrimaryToken(source windows.Token, service, system *windows.SID) (windows.Token, error) {
	if source == 0 || !isWindowsRelayServiceSID(service) || system == nil || !system.IsWellKnown(windows.WinLocalSystemSid) {
		return 0, errWindowsRelayThreadIsolation
	}
	protected, err := windows.SecurityDescriptorFromString("D:(A;;GA;;;" + system.String() + ")(A;;GA;;;" + service.String() + ")(A;;RC;;;OW)")
	if err != nil {
		return 0, errWindowsRelayThreadIsolation
	}
	acl, _, err := protected.DACL()
	if err != nil || acl == nil {
		return 0, errWindowsRelayThreadIsolation
	}
	var child windows.Token
	const childRights = windows.TOKEN_ASSIGN_PRIMARY | windows.TOKEN_DUPLICATE | windows.TOKEN_QUERY | windows.TOKEN_ADJUST_DEFAULT
	if err := windows.DuplicateTokenEx(source, childRights, nil, windows.SecurityImpersonation, windows.TokenPrimary, &child); err != nil {
		return 0, err
	}
	defaults := windowsTokenDefaultDACL{acl: acl}
	err = windows.SetTokenInformation(child, windows.TokenDefaultDacl, (*byte)(unsafe.Pointer(&defaults)), uint32(unsafe.Sizeof(defaults)))
	runtime.KeepAlive(protected)
	if err == nil {
		err = verifyWindowsRelayThreadDefaults(child, service, system)
	}
	if err != nil {
		child.Close()
		return 0, err
	}
	return child, nil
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
