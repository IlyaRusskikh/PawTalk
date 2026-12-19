package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
)

func qualifyWindowsRelayInstalledPlan(root string, reply windowsRelayInstalledPlanResponse,
	readOnly, volumeOwner func(windows.Handle) bool) (windowsRelayQualifiedInstalledPlan, error) {
	denied := windowsRelayQualifiedInstalledPlan{}
	if !filepath.IsAbs(root) || !strings.EqualFold(root, reply.Root) || !validWindowsRelayPlanVersion(reply.Version) ||
		!validWindowsRelayPlanVolume(reply.Project, reply.Volume) {
		return denied, errWindowsRelayInstalledPlan
	}
	installed, err := readWindowsRelayPlanFile(filepath.Join(root, "var", "lib", "pawtalk-manager", "installed.json"), 4*1024*1024, readOnly)
	if err != nil {
		return denied, err
	}
	digest := sha256.Sum256(installed)
	if hex.EncodeToString(digest[:]) != reply.InstalledSHA256 || !windowsRelayPlanMatchesInstalled(installed, reply) {
		return denied, errWindowsRelayInstalledPlan
	}
	workDir := filepath.Join(root, "opt", "pawtalk-server", reply.Version)
	marker, err := readWindowsRelayPlanFile(filepath.Join(workDir, "verified.json"), 16*1024, readOnly)
	if err != nil {
		return denied, err
	}
	if !windowsRelayPlanMatchesImages(marker, reply) {
		return denied, errWindowsRelayInstalledPlan
	}
	result := windowsRelayQualifiedInstalledPlan{
		root: root, workDir: workDir,
		serverImage:  filepath.Join(workDir, "pawtalk-server.exe"),
		liveKitImage: filepath.Join(workDir, "livekit-server.exe"),
		dataDir:      filepath.Join(root, "var", "lib", "pawtalk-data", reply.Volume),
		binding: windowsRelayWorkerBinding{
			Project: reply.Project, RelayID: reply.RelayID, Generation: reply.Generation, RuntimeID: reply.RuntimeID,
		},
		genesis: reply.Genesis, stateBinding: reply.InstalledSHA256, archiveSHA256: reply.ArchiveSHA256,
		floorSHA256: reply.FloorSHA256,
	}
	if reply.ConfigSHA256 != "" {
		config, err := readWindowsRelayPlanFile(filepath.Join(root, "etc", "pawtalk", "config.env"), 4096, readOnly)
		if err != nil {
			return denied, err
		}
		digest := sha256.Sum256(config)
		ip, ipErr := netip.ParseAddr(reply.PublicIP)
		port, portErr := strconv.Atoi(reply.Port)
		chat, chatErr := strconv.Atoi(reply.ChatMaxMB)
		if hex.EncodeToString(digest[:]) != reply.ConfigSHA256 || ipErr != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() ||
			portErr != nil || port < 1024 || port > 65532 || chatErr != nil || chat < 0 || chat > 1048576 ||
			(reply.UpdateProxy != "true" && reply.UpdateProxy != "false") {
			return denied, errWindowsRelayInstalledPlan
		}
		result.configSHA256, result.publicIP, result.port, result.chatMaxMB, result.updateProxy =
			reply.ConfigSHA256, reply.PublicIP, reply.Port, reply.ChatMaxMB, reply.UpdateProxy
	}
	if err := verifyWindowsRelayPlanImage(result.serverImage, reply.ServerSHA256, &result.imageSHA256, readOnly); err != nil {
		return denied, err
	}
	if err := verifyWindowsRelayPlanImage(result.liveKitImage, reply.LiveKitSHA256, &result.liveKitSHA256, readOnly); err != nil {
		return denied, err
	}
	directories, err := pinWindowsRelayLaunchDirectories(result.dataDir)
	if err != nil {
		return denied, errors.Join(errWindowsRelayInstalledPlan, err)
	}
	defer directories.close()
	if !volumeOwner(directories[len(directories)-1]) {
		return denied, errWindowsRelayInstalledPlan
	}
	owner, err := readWindowsRelayPlanFile(result.dataDir+".owner", 64, volumeOwner)
	if err != nil || string(owner) != reply.Project {
		return denied, errors.Join(errWindowsRelayInstalledPlan, err)
	}
	return result, nil
}

func windowsRelayPlanMatchesInstalled(encoded []byte, reply windowsRelayInstalledPlanResponse) bool {
	fields, err := windowsRelayPlanJSONObject(encoded)
	if err != nil {
		return false
	}
	var project, version, volume, archive string
	localPackage := fields["localPackage"]
	if len(localPackage) != 0 && string(localPackage) != "null" && string(localPackage) != `""` {
		return false
	}
	artifact, err := windowsRelayPlanJSONObject(fields["windows"])
	return err == nil && windowsRelayPlanString(artifact["sha256"], &archive) && archive == reply.ArchiveSHA256 &&
		windowsRelayPlanString(fields["project"], &project) && project == reply.Project &&
		windowsRelayPlanString(fields["version"], &version) && version == reply.Version &&
		windowsRelayPlanString(fields["volume"], &volume) && volume == reply.Volume
}

func windowsRelayPlanMatchesImages(encoded []byte, reply windowsRelayInstalledPlanResponse) bool {
	fields, err := windowsRelayPlanJSONObject(encoded)
	if err != nil || len(fields) != 2 {
		return false
	}
	files, err := windowsRelayPlanJSONObject(fields["files"])
	var archive, server, liveKit string
	return err == nil && windowsRelayPlanString(fields["sha256"], &archive) && archive == reply.ArchiveSHA256 &&
		windowsRelayPlanString(files["pawtalk-server.exe"], &server) && server == reply.ServerSHA256 &&
		windowsRelayPlanString(files["livekit-server.exe"], &liveKit) && liveKit == reply.LiveKitSHA256
}

func verifyWindowsRelayPlanImage(path, digest string, imageSHA256 *[sha256.Size]byte, authorize func(windows.Handle) bool) error {
	if !windowsRelayLaunchHex(digest, 2*sha256.Size) {
		return errWindowsRelayInstalledPlan
	}
	if _, err := hex.Decode(imageSHA256[:], []byte(digest)); err != nil {
		return errWindowsRelayInstalledPlan
	}
	image, err := openWindowsRelayVerifiedImage(path, *imageSHA256)
	if err != nil {
		return errors.Join(errWindowsRelayInstalledPlan, err)
	}
	defer image.Close()
	if !authorize(windows.Handle(image.Fd())) {
		return errWindowsRelayInstalledPlan
	}
	return nil
}

func windowsRelayPlanInstallerSecurity(handle windows.Handle) bool {
	return windowsRelayPlanFileSecurity(handle, true)
}

func windowsRelayPlanInstallerParents(install string, parents windowsRelayLaunchDirectories) bool {
	pinnedInstall := false
	for _, parent := range parents {
		if !pinnedInstall {
			_, pinnedInstall = windowsRelayFinalLaunchPath(parent, install, true)
		}
		if pinnedInstall && !windowsRelayPlanInstallerSecurity(parent) {
			return false
		}
	}
	return pinnedInstall
}

func windowsRelayPlanDataOwnerSecurity(handle windows.Handle) bool {
	return windowsRelayPlanFileSecurity(handle, false)
}

// The installer tree is publicly readable. The managed data tree instead
// allows LocalService's normal data access, with ownership/ACL writes reserved
// to SYSTEM and Administrators in both trees.
func windowsRelayPlanFileSecurity(handle windows.Handle, public bool) bool {
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(handle, &info) != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false
	}
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	return windowsRelayPlanDescriptorSecurity(descriptor, public,
		info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0)
}

type windowsRelayPlanReadState struct{ direct, effective, inherited bool }

func windowsRelayPlanDescriptorSecurity(descriptor *windows.SECURITY_DESCRIPTOR, public, directory bool) bool {
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil ||
		(!owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) && !owner.IsWellKnown(windows.WinLocalSystemSid)) {
		return false
	}
	minimum, maximum := uint16(3), uint16(3)
	if public {
		minimum, maximum = 4, 6
	}
	var dacl *windows.ACL
	for count := minimum; count <= maximum && dacl == nil; count++ {
		dacl = windowsRelayParkDACL(descriptor, count)
	}
	if dacl == nil {
		return false
	}
	const localDataAccess = 0x001301bf
	const readExecute = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE
	const genericReadExecute = windows.GENERIC_READ | windows.GENERIC_EXECUTE
	var system, admin bool
	var local, users windowsRelayPlanReadState
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		ace, sid := readWindowsRelayParkACE(dacl, i, 0)
		if ace == nil {
			ace, sid = readWindowsRelayParkACE(dacl, i, windows.CONTAINER_INHERIT_ACE|windows.OBJECT_INHERIT_ACE)
		}
		if ace == nil && public {
			ace, sid = readWindowsRelayParkACE(dacl, i,
				windows.CONTAINER_INHERIT_ACE|windows.OBJECT_INHERIT_ACE|windows.INHERIT_ONLY_ACE)
		}
		if ace == nil {
			return false
		}
		flags := ace.Header.AceFlags
		switch {
		case sid.IsWellKnown(windows.WinLocalSystemSid):
			if system || flags == windows.CONTAINER_INHERIT_ACE|windows.OBJECT_INHERIT_ACE|windows.INHERIT_ONLY_ACE ||
				ace.Mask != windowsRelayFileAllAccess && ace.Mask != windows.GENERIC_ALL {
				return false
			}
			system = true
		case sid.IsWellKnown(windows.WinBuiltinAdministratorsSid):
			if admin || flags == windows.CONTAINER_INHERIT_ACE|windows.OBJECT_INHERIT_ACE|windows.INHERIT_ONLY_ACE ||
				ace.Mask != windowsRelayFileAllAccess && ace.Mask != windows.GENERIC_ALL {
				return false
			}
			admin = true
		case sid.IsWellKnown(windows.WinLocalServiceSid):
			if !public {
				if local.direct || flags == windows.CONTAINER_INHERIT_ACE|windows.OBJECT_INHERIT_ACE|windows.INHERIT_ONLY_ACE ||
					ace.Mask != localDataAccess {
					return false
				}
				local.direct = true
				break
			}
			if !windowsRelayPlanReadACE(&local, flags, ace.Mask, readExecute, genericReadExecute) {
				return false
			}
		case public && sid.IsWellKnown(windows.WinBuiltinUsersSid):
			if !windowsRelayPlanReadACE(&users, flags, ace.Mask, readExecute, genericReadExecute) {
				return false
			}
		default:
			return false
		}
	}
	readValid := func(state windowsRelayPlanReadState) bool {
		return state.direct && !state.effective && !state.inherited ||
			!state.direct && state.effective && (state.inherited || !directory)
	}
	return system && admin && (public && readValid(local) && readValid(users) ||
		!public && local.direct)
}

func windowsRelayPlanReadACE(state *windowsRelayPlanReadState, flags byte, mask, effective, generic windows.ACCESS_MASK) bool {
	inherit := byte(windows.CONTAINER_INHERIT_ACE | windows.OBJECT_INHERIT_ACE)
	switch {
	case flags == inherit && (mask == effective || mask == generic), flags == 0 && mask == generic:
		if state.direct || state.effective || state.inherited {
			return false
		}
		state.direct = true
	case flags == 0 && mask == effective:
		if state.direct || state.effective {
			return false
		}
		state.effective = true
	case flags == inherit|windows.INHERIT_ONLY_ACE && mask == generic:
		if state.direct || state.inherited {
			return false
		}
		state.inherited = true
	default:
		return false
	}
	return true
}
