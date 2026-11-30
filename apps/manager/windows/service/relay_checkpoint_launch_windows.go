package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var errWindowsRelayCheckpointLaunch = errors.New("Windows Relay checkpoint capability was rejected")

// The caller retains the Manager endpoint and stage throughout the scoped
// capture and terminal proof. Only the opposite endpoint goes to Server.
type windowsRelayCheckpointLaunch struct {
	parent     *os.File
	peer       windows.Handle
	stage      windows.Handle
	path       string
	broker     windows.Handle
	brokerPath string
}

func openWindowsRelayCheckpointLaunch(root string, binding windowsRelayWorkerBinding, descriptor *windows.SECURITY_DESCRIPTOR,
	service *windows.SID) (_ *windowsRelayCheckpointLaunch, result error) {
	root, local := windowsRelayLocalLaunchPath(root)
	if !local || !windowsRelayLaunchHex(binding.RuntimeID, 32) || descriptor == nil {
		return nil, errWindowsRelayCheckpointLaunch
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil || !windowsRelayProcessSecurityMatches(descriptor, owner) ||
		(service != nil && (!owner.IsWellKnown(windows.WinLocalSystemSid) || !isWindowsRelayServiceSID(service))) {
		return nil, errWindowsRelayCheckpointLaunch
	}
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	directories, err := pinWindowsRelayLaunchDirectories(control)
	if err != nil {
		return nil, err
	}
	defer directories.close()
	if service != nil && !windowsRelayRegistrationAnchorSecurity(directories[len(directories)-1]) {
		return nil, errWindowsRelayCheckpointLaunch
	}
	// Release the final path pin for mkdir. The qualified Manager control ACL
	// protects the name until this process opens and pins the new directory.
	directories.close()
	stageDescriptor, err := windowsRelayCheckpointDirectorySecurity(owner, service)
	if err != nil {
		return nil, err
	}
	attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: stageDescriptor}
	stage := filepath.Join(control, "relay-checkpoint-stage-"+binding.RuntimeID)
	if err := windows.CreateDirectory(wide(stage), &attributes); err != nil {
		return nil, err
	}
	launch := &windowsRelayCheckpointLaunch{path: stage}
	defer func() {
		if result != nil {
			launch.close()
			_ = os.Remove(stage)
		}
	}()
	launch.stage, err = windows.CreateFile(wide(stage), windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	if !launch.matches(root, binding, descriptor, service) {
		return nil, errWindowsRelayCheckpointLaunch
	}
	launch.parent, launch.peer, err = openWindowsRelayCheckpointDuplex(descriptor)
	if err != nil {
		return nil, err
	}
	return launch, nil
}

func windowsRelayCheckpointDirectorySecurity(owner, service *windows.SID) (*windows.SECURITY_DESCRIPTOR, error) {
	sddl := "O:" + owner.String() + "D:P(A;OICI;FA;;;" + owner.String() + ")"
	if service != nil {
		sddl += "(A;;0x001201bf;;;" + service.String() + ")(A;OICIIO;0x001301ff;;;" + service.String() + ")"
	}
	return windows.SecurityDescriptorFromString(sddl)
}

// Called only by the qualified owner with its selected room. The Server
// independently binds the transferred object to its installed room snapshot.
func (launch *windowsRelayCheckpointLaunch) openBroker(root, room string, binding windowsRelayWorkerBinding,
	descriptor *windows.SECURITY_DESCRIPTOR, service *windows.SID) error {
	if !launch.matches(root, binding, descriptor, service) || launch.broker != 0 ||
		!strings.EqualFold(filepath.Dir(room), filepath.Join(root, "var", "lib", "pawtalk-data")) ||
		!validWindowsRelayPlanVolume(binding.Project, filepath.Base(room)) ||
		!windowsRelayLaunchHex(binding.RelayID, 64) || !windowsRelayLaunchHex(binding.Generation, 64) {
		return errWindowsRelayCheckpointLaunch
	}
	parents, err := pinWindowsRelayLaunchDirectories(room)
	if err != nil {
		return err
	}
	defer parents.close()
	if service != nil && !windowsRelayPlanDataOwnerSecurity(parents[len(parents)-1]) {
		return errWindowsRelayCheckpointLaunch
	}
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	controlParents, err := pinWindowsRelayLaunchDirectories(control)
	if err != nil {
		return err
	}
	defer controlParents.close()
	if service != nil && !windowsRelayRegistrationAnchorSecurity(controlParents[len(controlParents)-1]) {
		return errWindowsRelayCheckpointLaunch
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil {
		return errWindowsRelayCheckpointLaunch
	}
	security, err := windowsRelayCheckpointDirectorySecurity(owner, service)
	if err != nil {
		return err
	}
	path := filepath.Join(control, windowsRelayBrokerLeaf(binding.RelayID, binding.Generation, filepath.Base(room)))
	attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: security}
	if err := windows.CreateDirectory(wide(path), &attributes); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	broker, err := windows.CreateFile(wide(path), windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	if _, exact := windowsRelayFinalLaunchPath(broker, path, true); !exact || !windowsRelayLaunchPayloadMatches(broker, descriptor, service) {
		_ = windows.CloseHandle(broker)
		return errWindowsRelayCheckpointLaunch
	}
	launch.broker, launch.brokerPath = broker, path
	return nil
}

func windowsRelayBrokerLeaf(relayID, generation, volume string) string {
	key := sha256.Sum256([]byte(relayID + ":" + generation + ":" + strings.ToLower(volume)))
	return "relay-broker-" + hex.EncodeToString(key[:])
}

func (launch *windowsRelayCheckpointLaunch) matches(root string, binding windowsRelayWorkerBinding, descriptor *windows.SECURITY_DESCRIPTOR,
	service *windows.SID) bool {
	if launch == nil || launch.stage == 0 || launch.stage == windows.InvalidHandle ||
		launch.path != filepath.Join(root, "var", "lib", "pawtalk-manager", "relay-checkpoint-stage-"+binding.RuntimeID) {
		return false
	}
	_, exact := windowsRelayFinalLaunchPath(launch.stage, launch.path, true)
	var filesystem [16]uint16
	return exact && windows.GetVolumeInformationByHandle(launch.stage, nil, 0, nil, nil, nil, &filesystem[0], uint32(len(filesystem))) == nil &&
		windows.UTF16ToString(filesystem[:]) == "NTFS" && windowsRelayLaunchPayloadMatches(launch.stage, descriptor, service)
}

func (launch *windowsRelayCheckpointLaunch) close() {
	if launch.parent != nil {
		launch.parent.Close()
		launch.parent = nil
	}
	if launch.peer != 0 && launch.peer != windows.InvalidHandle {
		windows.CloseHandle(launch.peer)
		launch.peer = 0
	}
	if launch.stage != 0 && launch.stage != windows.InvalidHandle {
		windows.CloseHandle(launch.stage)
		launch.stage = 0
	}
	if launch.broker != 0 && launch.broker != windows.InvalidHandle {
		windows.CloseHandle(launch.broker)
		launch.broker = 0
	}
}

func openWindowsRelayCheckpointDuplex(descriptor *windows.SECURITY_DESCRIPTOR) (_ *os.File, _ windows.Handle, result error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, 0, err
	}
	name := `\\.\pipe\PawTalk.Relay.Checkpoint.` + hex.EncodeToString(nonce[:])
	attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	parent, err := windows.CreateNamedPipe(wide(name), windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE|windows.FILE_FLAG_OVERLAPPED,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 64*1024, 64*1024, 1000, &attributes)
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		if result != nil {
			windows.CloseHandle(parent)
		}
	}()
	peer, err := windows.CreateFile(wide(name), windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		if result != nil {
			windows.CloseHandle(peer)
		}
	}()
	var connection windows.Overlapped
	if err := windows.ConnectNamedPipe(parent, &connection); !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		if errors.Is(err, windows.ERROR_IO_PENDING) {
			_ = windows.CancelIoEx(parent, &connection)
			var received uint32
			_ = windows.GetOverlappedResult(parent, &connection, &received, true)
		}
		return nil, 0, errors.Join(errWindowsRelayCheckpointLaunch, err)
	}
	var pid uint32
	if windows.GetNamedPipeClientProcessId(parent, &pid) != nil || pid != windows.GetCurrentProcessId() {
		return nil, 0, errWindowsRelayCheckpointLaunch
	}
	stream := os.NewFile(uintptr(parent), name)
	if stream == nil {
		return nil, 0, errWindowsRelayCheckpointLaunch
	}
	return stream, peer, nil
}
