package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

const windowsRelayInstalledServeCommand = "relay-installed-windows-v1"

// Supplied only by a trusted local launch owner with an explicitly approved
// artifact and installed entry point. Recovery-schema eligibility and a
// version number cannot select this policy.
type windowsRelayInstalledLaunchPolicy struct {
	archiveSHA256               string
	serverSHA256, liveKitSHA256 [sha256.Size]byte
	publicIP                    netip.Addr
	port, chatMaxMB             int
	updateProxy                 bool
	checkpointLimits            windowsRelayCheckpointLimits
}

func (policy *windowsRelayInstalledLaunchPolicy) qualify(installed windowsRelayQualifiedInstalledPlan) (windowsRelayVerifiedLaunchPlan, error) {
	denied := windowsRelayVerifiedLaunchPlan{}
	if policy == nil || !windowsRelayLaunchHex(policy.archiveSHA256, 64) || policy.archiveSHA256 != installed.archiveSHA256 ||
		policy.serverSHA256 == ([sha256.Size]byte{}) || policy.serverSHA256 != installed.imageSHA256 ||
		policy.liveKitSHA256 == ([sha256.Size]byte{}) || policy.liveKitSHA256 != installed.liveKitSHA256 ||
		!policy.publicIP.Is4() || policy.publicIP.IsUnspecified() || policy.publicIP.IsMulticast() ||
		policy.port < 1024 || policy.port > 65532 || policy.chatMaxMB < 0 || policy.chatMaxMB > 1048576 ||
		!policy.checkpointLimits.valid() {
		return denied, errWindowsRelayInstalledLaunchPolicyUnavailable
	}
	if installed.configSHA256 != "" && (policy.publicIP.String() != installed.publicIP ||
		strconv.Itoa(policy.port) != installed.port || strconv.Itoa(policy.chatMaxMB) != installed.chatMaxMB ||
		strconv.FormatBool(policy.updateProxy) != installed.updateProxy) {
		return denied, errWindowsRelayInstalledLaunchPolicyUnavailable
	}
	systemRoot, err := windows.GetWindowsDirectory()
	if err != nil {
		return denied, err
	}
	binding, err := json.Marshal(installed.binding)
	if err != nil {
		return denied, err
	}
	return windowsRelayVerifiedLaunchPlan{
		root: installed.root, serverImage: installed.serverImage, workDir: installed.workDir, imageSHA256: installed.imageSHA256,
		binding: installed.binding, genesis: installed.genesis, stateBinding: installed.stateBinding,
		brokerRoom: installed.dataDir, checkpointLimits: policy.checkpointLimits,
		serverArgs: func(handle windows.Handle) []string {
			return []string{"serve", windowsRelayInstalledServeCommand, strconv.FormatUint(uint64(handle), 10),
				installed.root, string(binding), installed.genesis}
		},
		environment: []string{
			"SystemRoot=" + systemRoot, "WINDIR=" + systemRoot,
			"PAWTALK_PUBLIC_IP=" + policy.publicIP.String(), "PAWTALK_PORT=" + strconv.Itoa(policy.port),
			"PAWTALK_CHAT_MAX_MB=" + strconv.Itoa(policy.chatMaxMB),
			"PAWTALK_UPDATE_PROXY=" + strconv.FormatBool(policy.updateProxy),
			"PAWTALK_DATA_DIR=" + installed.dataDir, "PAWTALK_LIVEKIT_EXECUTABLE=" + installed.liveKitImage,
		},
	}, nil
}

func openWindowsRelayInstalledLaunchCapabilities(plan windowsRelayQualifiedInstalledPlan,
	system, service *windows.SID) (windows.Handle, *windowsRelayCheckpointLaunch, error) {
	if system == nil || !system.IsWellKnown(windows.WinLocalSystemSid) || !isWindowsRelayServiceSID(service) {
		return 0, nil, errWindowsRelayLaunchPlan
	}
	descriptor, err := windows.SecurityDescriptorFromString("O:SYD:P(A;;GA;;;SY)")
	if err != nil {
		return 0, nil, err
	}
	payload, err := openWindowsRelayInstalledPayload(plan, descriptor, system, service)
	if err != nil {
		return 0, nil, err
	}
	checkpoint, err := openWindowsRelayCheckpointLaunch(plan.root, plan.binding, descriptor, service)
	if err != nil {
		windows.CloseHandle(payload)
		return 0, nil, err
	}
	return payload, checkpoint, nil
}

func openWindowsRelayInstalledPayload(plan windowsRelayQualifiedInstalledPlan, descriptor *windows.SECURITY_DESCRIPTOR,
	owner, service *windows.SID) (windows.Handle, error) {
	path := filepath.Join(plan.dataDir, "relay-payload-"+plan.binding.RelayID+"-"+plan.binding.Generation)
	if plan.genesis != "" {
		security, err := windowsRelayCheckpointDirectorySecurity(owner, service)
		if err != nil {
			return 0, err
		}
		attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: security}
		if err := windows.CreateDirectory(wide(path), &attributes); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return 0, err
		}
	}
	payload, err := windows.CreateFile(wide(path), windowsRelayPayloadAccess,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, err
	}
	if _, exact := windowsRelayFinalLaunchPath(payload, path, true); !exact || !windowsRelayLaunchPayloadMatches(payload, descriptor, service) {
		windows.CloseHandle(payload)
		return 0, errWindowsRelayLaunchPlan
	}
	return payload, nil
}
