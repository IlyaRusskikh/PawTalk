//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func relayV2BrokerSnapshotParent(source string) (string, error) {
	return filepath.Dir(source), nil
}

func relayV2BrokerSnapshotSourcePinned(source, resolved string) bool {
	return strings.EqualFold(source, resolved)
}

// The temporary copy inherits only the installed broker parent's protected
// LocalSystem/service ACL. Refuse an unexpected parent, owner, ACE, or reparse
// point before copying ciphertext into the directory.
func relayV2BrokerSnapshotDirectorySecure(parent, target string) bool {
	if !strings.EqualFold(filepath.Base(parent), "pawtalk-manager") ||
		!strings.EqualFold(filepath.Base(filepath.Dir(parent)), "lib") ||
		!strings.EqualFold(filepath.Base(filepath.Dir(filepath.Dir(parent))), "var") ||
		filepath.Dir(target) != parent {
		return false
	}
	root := filepath.Dir(filepath.Dir(filepath.Dir(parent)))
	owner, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return false
	}
	parentPin, err := openWindowsRelayPinnedObject(parent, true)
	if err != nil {
		return false
	}
	defer parentPin.Close()
	if !windowsRelayCheckpointStageSecurity(windows.Handle(parentPin.Fd()), owner, root) {
		return false
	}
	targetPin, err := openWindowsRelayPinnedObject(target, true)
	if err != nil {
		return false
	}
	defer targetPin.Close()
	descriptor, err := windows.GetSecurityInfo(windows.Handle(targetPin.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	actualOwner, _, ownerErr := descriptor.Owner()
	acl, _, aclErr := descriptor.DACL()
	if ownerErr != nil || actualOwner == nil || !actualOwner.Equals(owner) ||
		aclErr != nil || acl == nil || acl.AceCount == 0 || acl.AceCount > 4 {
		return false
	}
	nameHash := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(root))))
	service, _, _, err := windows.LookupSID("", `NT SERVICE\PawTalkServer-`+hex.EncodeToString(nameHash[:4]))
	if err != nil {
		return false
	}
	var systemACE bool
	for index := uint32(0); index < uint32(acl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, index, &ace) != nil || ace == nil ||
			ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
			int(ace.Header.AceSize) < int(unsafe.Offsetof(windows.ACCESS_ALLOWED_ACE{}.SidStart))+8 {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsValid() || int(ace.Header.AceSize) != int(unsafe.Offsetof(windows.ACCESS_ALLOWED_ACE{}.SidStart))+sid.Len() ||
			(!sid.Equals(owner) && !sid.Equals(service)) {
			return false
		}
		if sid.Equals(owner) {
			systemACE = true
		}
	}
	return systemACE
}
