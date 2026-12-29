package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// This command has no network listener. It is an offline Server writer used
// only by the installed, stopped Windows Manager service. The ordinary
// relay-reset-worker command remains Linux-only.
func runStandaloneWindowsRelayResetWorker(args []string) error {
	if len(args) != 6 || !windowsRelayRecoveryLocalPath(args[0]) || !windowsRelayRecoveryLocalPath(args[1]) ||
		!validHexID(args[2], 64) || !relayWindowsResetCurrentSystem() {
		return errRelayHostObservationDenied
	}
	root, room, binding := args[0], args[1], args[2]
	parent, err := relayWindowsResetInheritedHandle(args[3])
	if err != nil {
		return err
	}
	defer windows.CloseHandle(parent)
	fence, err := relayWindowsResetInheritedHandle(args[4])
	if err != nil || fence == parent {
		return errRelayHostObservationDenied
	}
	defer windows.CloseHandle(fence)
	volume, err := relayWindowsResetInheritedHandle(args[5])
	if err != nil || volume == parent || volume == fence {
		return errRelayHostObservationDenied
	}
	defer windows.CloseHandle(volume)
	if !relayWindowsResetManagerParent(root, parent) || !relayWindowsResetStoppedFence(root, fence) ||
		!verifyWindowsRelayInstalledFileSecurity(volume, true) {
		return errRelayHostObservationDenied
	}
	roomPin, err := openWindowsRelayPinnedObject(room, true)
	if err != nil {
		return err
	}
	defer roomPin.Close()
	if !sameWindowsRelayBrokerDirectory(volume, windows.Handle(roomPin.Fd())) {
		return errRelayHostObservationDenied
	}
	// The room's signed installed state, not the command line, chooses the
	// project and exact version whose bytes may execute this writer.
	ownerPath := room + ".owner"
	ownerPin, err := openWindowsRelayPinnedObject(ownerPath, false)
	if err != nil {
		return err
	}
	defer ownerPin.Close()
	owner, err := io.ReadAll(io.LimitReader(ownerPin, 64))
	if err != nil || len(owner) != len("pawtalk-")+12 {
		return errRelayHostObservationDenied
	}
	project := string(owner)
	if !strings.HasPrefix(project, "pawtalk-") || !validHexID(strings.TrimPrefix(project, "pawtalk-"), 12) {
		return errRelayHostObservationDenied
	}
	return relayWindowsRunQualifiedResetWorker(root, room, binding, project, parent, fence, volume)
}

func relayWindowsRunQualifiedResetWorker(root, room, binding, project string, parent, fence, volume windows.Handle) error {
	current := func(handle windows.Handle, data bool) bool {
		return relayWindowsResetProcessAlive(parent) && relayWindowsResetStoppedFence(root, fence) &&
			verifyWindowsRelayInstalledFileSecurity(handle, data)
	}
	snapshot, err := pinWindowsRelayInstalledSnapshot(root, room, project, current)
	if err != nil {
		return err
	}
	defer snapshot.close()
	if snapshot.digest != binding {
		return errRelayHostObservationDenied
	}
	var version string
	if json.Unmarshal(snapshot.fields["version"], &version) != nil || !validWindowsRelayArtifactVersion(version) {
		return errRelayHostObservationDenied
	}
	liveKit := filepath.Join(root, "opt", "pawtalk-server", version, "livekit-server.exe")
	artifacts, err := pinWindowsRelayDispatchArtifactsForLaunch(snapshot, root, liveKit, current)
	if err != nil {
		return err
	}
	defer artifacts.close()
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 55*time.Second)
	defer cancel()
	// A dead Manager cannot leave a free-running writer behind. Every Host
	// exchange and SQLite operation observes this cancellation; the Host floor
	// remains quarantined if a commit or reply becomes ambiguous.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			if !relayWindowsResetProcessAlive(parent) || !relayWindowsResetStoppedFence(root, fence) {
				cancel()
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	input, err := relayWindowsResetRequireDenyPolicy(os.Stdin)
	if err == nil {
		err = runWindowsRelayResetWorker(ctx, root, room, binding, volume, current, input, os.Stdout)
	}
	cancel()
	<-done
	return err
}

func relayWindowsResetRequireDenyPolicy(input io.Reader) (io.Reader, error) {
	if input == nil {
		return nil, errRelayResetWorkerProtocol
	}
	reader := bufio.NewReaderSize(input, relayResetWorkerLimit+1)
	line, err := reader.ReadSlice('\n')
	if err != nil || len(line) < 2 || len(line) > relayResetWorkerLimit {
		return nil, errRelayResetWorkerProtocol
	}
	var config relayResetWorkerInput
	if json.Unmarshal(line[:len(line)-1], &config) != nil || config.DenyPolicy == nil {
		return nil, errRelayResetWorkerProtocol
	}
	if _, valid := config.denyPolicyPlan(); !valid {
		return nil, errRelayResetWorkerProtocol
	}
	// The underlying worker re-parses the exact original bytes, authenticates
	// the bound policy source and commits it with the new generation.
	return io.MultiReader(bytes.NewReader(line), reader), nil
}

func relayWindowsResetCurrentSystem() bool {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	return err == nil && user.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
}

func relayWindowsResetInheritedHandle(raw string) (windows.Handle, error) {
	value, err := strconv.ParseUint(raw, 10, strconv.IntSize)
	handle := windows.Handle(value)
	if err != nil || value == 0 || handle == windows.InvalidHandle || uint64(handle) != value ||
		strconv.FormatUint(value, 10) != raw || !relayWindowsHandleInherited(handle) ||
		windows.SetHandleInformation(handle, windows.HANDLE_FLAG_INHERIT, 0) != nil {
		return 0, errRelayHostObservationDenied
	}
	return handle, nil
}

func relayWindowsResetProcessAlive(process windows.Handle) bool {
	status, err := windows.WaitForSingleObject(process, 0)
	return err == nil && status == uint32(windows.WAIT_TIMEOUT)
}

func relayWindowsResetManagerParent(root string, parent windows.Handle) bool {
	if !relayWindowsResetProcessAlive(parent) || !windowsRelayRecoveryLocalPath(root) {
		return false
	}
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil || !strings.EqualFold(filepath.Dir(root), programData) {
		return false
	}
	pid, err := windows.GetProcessId(parent)
	if err != nil || pid <= 1 || pid != uint32(os.Getppid()) {
		return false
	}
	var token windows.Token
	if windows.OpenProcessToken(parent, windows.TOKEN_QUERY, &token) != nil {
		return false
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil || !user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return false
	}
	name := relayWindowsResetServiceName("Manager", root)
	scm, err := mgr.Connect()
	if err != nil {
		return false
	}
	defer scm.Disconnect()
	manager, err := scm.OpenService(name)
	if err != nil {
		return false
	}
	defer manager.Close()
	status, err := manager.Query()
	if err != nil || status.State != svc.Running || status.ProcessId != pid {
		return false
	}
	config, err := manager.Config()
	if err != nil || config.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS {
		return false
	}
	args, err := windows.DecomposeCommandLine(config.BinaryPathName)
	if err != nil || len(args) != 4 || args[1] != "--service" || args[2] != "manager" ||
		!strings.EqualFold(args[3], root) || !filepath.IsAbs(args[0]) {
		return false
	}
	var image [32768]uint16
	length := uint32(len(image))
	if windows.QueryFullProcessImageName(parent, 0, &image[0], &length) != nil || length == 0 || length >= uint32(len(image)) ||
		!strings.EqualFold(windows.UTF16ToString(image[:length]), args[0]) {
		return false
	}
	server, err := scm.OpenService(relayWindowsResetServiceName("Server", root))
	if err != nil {
		return false
	}
	defer server.Close()
	serverStatus, err := server.Query()
	if err != nil || serverStatus.State != svc.Stopped || serverStatus.ProcessId != 0 {
		return false
	}
	serverConfig, err := server.Config()
	if err != nil || serverConfig.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS ||
		(serverConfig.SidType != windows.SERVICE_SID_TYPE_UNRESTRICTED && serverConfig.SidType != windows.SERVICE_SID_TYPE_RESTRICTED) ||
		!strings.EqualFold(serverConfig.ServiceStartName, `NT AUTHORITY\LocalService`) {
		return false
	}
	serverArgs, err := windows.DecomposeCommandLine(serverConfig.BinaryPathName)
	return err == nil && len(serverArgs) == 4 && strings.EqualFold(serverArgs[0], args[0]) &&
		serverArgs[1] == "--service" && serverArgs[2] == "server" && strings.EqualFold(serverArgs[3], root)
}

func relayWindowsResetServiceName(kind, root string) string {
	digest := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(root))))
	return "PawTalk" + kind + "-" + hex.EncodeToString(digest[:4])
}

func relayWindowsResetStoppedFence(root string, fence windows.Handle) bool {
	path := filepath.Join(root, "var", "lib", "pawtalk-manager", "relay-windows-launch.lock")
	var resolved [32768]uint16
	length, err := windows.GetFinalPathNameByHandle(fence, &resolved[0], uint32(len(resolved)), 0)
	var info windows.ByHandleFileInformation
	if err != nil || length == 0 || length >= uint32(len(resolved)) ||
		!strings.EqualFold(windows.UTF16ToString(resolved[:length]), `\\?\`+path) ||
		windows.GetFileInformationByHandle(fence, &info) != nil || info.NumberOfLinks != 1 ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE) != 0 {
		return false
	}
	var filesystem [16]uint16
	if windows.GetVolumeInformationByHandle(fence, nil, 0, nil, nil, nil, &filesystem[0], uint32(len(filesystem))) != nil ||
		windows.UTF16ToString(filesystem[:]) != "NTFS" {
		return false
	}
	descriptor, err := windows.GetSecurityInfo(fence, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, ownerErr := descriptor.Owner()
	control, _, controlErr := descriptor.Control()
	service, _, _, serviceErr := windows.LookupSID("", `NT SERVICE\`+relayWindowsResetServiceName("Server", root))
	if ownerErr != nil || serviceErr != nil || controlErr != nil || owner == nil || !owner.IsWellKnown(windows.WinLocalSystemSid) ||
		control&windows.SE_DACL_PROTECTED == 0 || !relayWindowsResetFenceDACL(descriptor, service) {
		return false
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	contender, err := windows.CreateFile(name, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err == nil {
		windows.CloseHandle(contender)
	}
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}

func relayWindowsResetFenceDACL(descriptor *windows.SECURITY_DESCRIPTOR, service *windows.SID) bool {
	if descriptor == nil || service == nil || !service.IsValid() {
		return false
	}
	acl, _, err := descriptor.DACL()
	if err != nil || acl == nil || acl.AceCount != 2 {
		return false
	}
	const full = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1ff
	var systemAllowed, serviceAllowed bool
	for i := uint32(0); i < 2; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil || ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
			ace.Header.AceFlags != 0 || int(ace.Header.AceSize) < int(unsafe.Offsetof(ace.SidStart))+8 {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsValid() || int(ace.Header.AceSize) != int(unsafe.Offsetof(ace.SidStart))+sid.Len() {
			return false
		}
		if sid.IsWellKnown(windows.WinLocalSystemSid) {
			systemAllowed = ace.Mask == full || ace.Mask == windows.GENERIC_ALL
		} else if sid.Equals(service) {
			serviceAllowed = ace.Mask == windows.FILE_GENERIC_READ
		} else {
			return false
		}
	}
	return systemAllowed && serviceAllowed
}
