package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const windowsRelayInstalledStateLimit = 4 * 1024 * 1024

type windowsRelayInstalledSnapshot struct {
	handles []*os.File
	digest  string
	fields  map[string]json.RawMessage
}

func (snapshot *windowsRelayInstalledSnapshot) close() {
	for index := len(snapshot.handles) - 1; index >= 0; index-- {
		_ = snapshot.handles[index].Close()
	}
	snapshot.handles = nil
}

// Called only by a trusted Windows standalone owner which supplies the
// qualified policy. Neither a directory nor a digest alone grants Relay use.
func configuredStandaloneWindowsInstalledRelayOwner(root string, inherited windows.Handle,
	binding relayHostBinding, genesis string, policy standaloneRelayPolicy) standaloneRelayOwner {
	return func(ctx context.Context, store *membershipStore, roomDir string) (*relayMailboxHTTPHandler, func(), error) {
		installedRoot := root
		programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
		if err != nil || !strings.EqualFold(filepath.Dir(root), programData) {
			installedRoot = ""
		}
		system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
		if err != nil {
			return nil, nil, errRelayHostObservationDenied
		}
		return prepareStandaloneWindowsInstalledRelay(ctx, store, installedRoot, roomDir, inherited, system, binding, genesis, policy,
			verifyWindowsRelayInstalledFileSecurity)
	}
}

func prepareStandaloneWindowsInstalledRelay(ctx context.Context, store *membershipStore, root, roomDir string,
	inherited windows.Handle, owner *windows.SID, binding relayHostBinding, genesis string, policy standaloneRelayPolicy,
	authorize func(windows.Handle, bool) bool) (*relayMailboxHTTPHandler, func(), error) {
	bootstrap, err := readWindowsRelayScopedBootstrap(inherited, owner)
	if err != nil {
		return nil, nil, fmt.Errorf("read scoped Windows Relay launch: %w", err)
	}
	defer bootstrap.close()
	if ctx.Err() != nil {
		return nil, nil, errRelayHostObservationDenied
	}
	snapshot, err := pinWindowsRelayInstalledSnapshot(root, roomDir, binding.Project, authorize)
	if err != nil {
		return nil, nil, fmt.Errorf("pin installed Windows Relay state: %w", err)
	}
	defer snapshot.close()
	expected := relayWindowsScopedBootstrapMetadata{relayHostBinding: binding, Genesis: genesis,
		Policy: relayWindowsScopedBootstrapPolicy, StateBinding: snapshot.digest}
	if bootstrap.metadata != expected || ctx.Err() != nil {
		return nil, nil, fmt.Errorf("bind installed Windows Relay state: %w", errRelayHostObservationDenied)
	}
	return prepareScopedWindowsInstalledRelay(ctx, store, root, roomDir, owner, binding, genesis, policy, &bootstrap, nil)
}

func prepareScopedWindowsInstalledRelay(ctx context.Context, store *membershipStore, root, roomDir string,
	owner *windows.SID, binding relayHostBinding, genesis string, policy standaloneRelayPolicy,
	bootstrap *relayWindowsScopedBootstrap, checkpoint *windowsRelayCheckpoint,
	transport ...relayWindowsHostTransport) (*relayMailboxHTTPHandler, func(), error) {
	if len(transport) > 1 {
		return nil, nil, errRelayHostObservationDenied
	}
	if policy.embeddedBroker != (bootstrap.brokerDirectory != 0) {
		return nil, nil, fmt.Errorf("match Windows Relay broker policy to launch capability: %w", errRelayHostObservationDenied)
	}
	if bootstrap.checkpointPipe == 0 && bootstrap.checkpointStage == 0 {
		return prepareStandaloneWindowsRelayBootstrap(ctx, store, owner, binding, genesis, policy, &bootstrap.relayWindowsBootstrap)
	}
	checkpointPolicy, err := qualifyWindowsRelayCheckpoint(policy, bootstrap.metadata.StateBinding)
	if err != nil {
		return nil, nil, err
	}
	if checkpoint == nil {
		checkpoint, err = openWindowsRelayCheckpoint(root, binding.RuntimeID, bootstrap.checkpointPipe, bootstrap.checkpointStage, owner)
		if err != nil {
			return nil, nil, fmt.Errorf("open installed Windows Relay checkpoint channel: %w", err)
		}
	}
	if checkpoint.reusable && checkpoint.stream.SetDeadline(time.Time{}) != nil {
		return nil, nil, fmt.Errorf("reset installed Windows Relay checkpoint channel: %w", errRelayCheckpointWireDenied)
	}
	policy.checkpoint = nil
	var openBroker func() (*windowsRelayBrokerLease, error)
	if bootstrap.brokerDirectory != 0 {
		openBroker = func() (*windowsRelayBrokerLease, error) {
			return openWindowsRelayBrokerLease(root, roomDir, binding, bootstrap.brokerDirectory, owner)
		}
	}
	relay, stopRelay, err := prepareStandaloneWindowsRelayPayload(ctx, store, owner, binding, genesis, policy,
		&bootstrap.relayWindowsBootstrap, openBroker, transport...)
	if err != nil {
		if !checkpoint.reusable {
			checkpoint.close()
		}
		return nil, nil, fmt.Errorf("prepare installed Windows Relay mailbox: %w", err)
	}
	if !windowsRelayCanCheckpointBroker(relay.mailbox.broker) {
		if !checkpoint.reusable {
			checkpoint.close()
		}
		stopRelay()
		return nil, nil, errRelayCheckpointWireDenied
	}
	stopCheckpoint := checkpoint.start(ctx, relay.mailbox, checkpointPolicy)
	stopRuntimeStatus := startInstalledWindowsRelayRuntimeStatus(ctx, relay.mailbox, &bootstrap.relayWindowsBootstrap, owner, transport...)
	return relay, func() {
		stopRuntimeStatus()
		stopCheckpoint()
		stopRelay()
	}, nil
}

func pinWindowsRelayInstalledSnapshot(root, roomDir, project string, authorize func(windows.Handle, bool) bool) (_ *windowsRelayInstalledSnapshot, result error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || len(filepath.VolumeName(root)) != 2 ||
		!filepath.IsAbs(roomDir) || filepath.Clean(roomDir) != roomDir || authorize == nil ||
		!strings.HasPrefix(project, "pawtalk-") || !validHexID(strings.TrimPrefix(project, "pawtalk-"), 12) {
		return nil, errRelayHostObservationDenied
	}
	volumeRoot, err := windows.UTF16PtrFromString(filepath.VolumeName(root) + "\\")
	if err != nil || windows.GetDriveType(volumeRoot) != windows.DRIVE_FIXED {
		return nil, errRelayHostObservationDenied
	}
	snapshot := &windowsRelayInstalledSnapshot{}
	defer func() {
		if result != nil {
			snapshot.close()
		}
	}()
	record, err := snapshot.open(filepath.Join(root, "var", "lib", "pawtalk-manager", "installed.json"), false, false, authorize)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(record, windowsRelayInstalledStateLimit+1))
	if err != nil || len(body) > windowsRelayInstalledStateLimit {
		return nil, errRelayHostObservationDenied
	}
	defer clear(body)
	snapshot.fields, err = decodeWindowsRelayInstalledFields(body)
	if err != nil {
		return nil, err
	}
	volume, err := windowsRelayInstalledVolume(snapshot.fields, project)
	if err != nil || !strings.EqualFold(roomDir, filepath.Join(root, "var", "lib", "pawtalk-data", volume)) {
		return nil, errRelayHostObservationDenied
	}
	if _, err := snapshot.open(roomDir, true, true, authorize); err != nil {
		return nil, err
	}
	owner, err := snapshot.open(roomDir+".owner", false, true, authorize)
	if err != nil {
		return nil, err
	}
	identity, err := io.ReadAll(io.LimitReader(owner, 64))
	if err != nil || string(identity) != project {
		return nil, errRelayHostObservationDenied
	}
	digest := sha256.Sum256(body)
	snapshot.digest = hex.EncodeToString(digest[:])
	return snapshot, nil
}

func (snapshot *windowsRelayInstalledSnapshot) open(path string, directory, data bool,
	authorize func(windows.Handle, bool) bool) (*os.File, error) {
	file, err := openWindowsRelayPinnedObject(path, directory)
	if err != nil {
		return nil, err
	}
	if !authorize(windows.Handle(file.Fd()), data) {
		_ = file.Close()
		return nil, errRelayHostObservationDenied
	}
	snapshot.handles = append(snapshot.handles, file)
	return file, nil
}

func openWindowsRelayPinnedObject(path string, directory bool) (*os.File, error) {
	share := uint32(windows.FILE_SHARE_READ)
	if directory {
		share |= windows.FILE_SHARE_WRITE
	}
	return openWindowsRelayPinnedObjectWithShare(path, directory, share)
}

func openWindowsRelayPinnedObjectWithShare(path string, directory bool, share uint32) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, errRelayHostObservationDenied
	}
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if directory {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, share, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return nil, errRelayHostObservationDenied
	}
	var info windows.ByHandleFileInformation
	var filesystem [16]uint16
	var resolved [32768]uint16
	kind, kindErr := windows.GetFileType(handle)
	length, pathErr := windows.GetFinalPathNameByHandle(handle, &resolved[0], uint32(len(resolved)), 0)
	valid := kindErr == nil && kind == windows.FILE_TYPE_DISK && pathErr == nil && length != 0 && length < uint32(len(resolved)) &&
		strings.EqualFold(windows.UTF16ToString(resolved[:length]), "\\\\?\\"+path) &&
		windows.GetFileInformationByHandle(handle, &info) == nil &&
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 &&
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) == directory &&
		(directory || info.NumberOfLinks == 1) &&
		windows.GetVolumeInformationByHandle(handle, nil, 0, nil, nil, nil, &filesystem[0], uint32(len(filesystem))) == nil &&
		windows.UTF16ToString(filesystem[:]) == "NTFS"
	if !valid {
		_ = windows.CloseHandle(handle)
		return nil, errRelayHostObservationDenied
	}
	return os.NewFile(uintptr(handle), path), nil
}

func decodeWindowsRelayInstalledVolume(body []byte, project string) (string, error) {
	fields, err := decodeWindowsRelayInstalledFields(body)
	if err != nil {
		return "", err
	}
	return windowsRelayInstalledVolume(fields, project)
}

func decodeWindowsRelayInstalledFields(body []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, errRelayHostObservationDenied
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		key, valid := token.(string)
		if err != nil || !valid || fields[key] != nil {
			return nil, errRelayHostObservationDenied
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return nil, errRelayHostObservationDenied
		}
		fields[key] = raw
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, errRelayHostObservationDenied
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errRelayHostObservationDenied
	}
	return fields, nil
}

func windowsRelayInstalledVolume(fields map[string]json.RawMessage, project string) (string, error) {
	var storedProject, volume string
	if json.Unmarshal(fields["project"], &storedProject) != nil || storedProject != project ||
		json.Unmarshal(fields["volume"], &volume) != nil {
		return "", errRelayHostObservationDenied
	}
	restore, ok := strings.CutPrefix(volume, project+"-restore-")
	if volume != project && (!ok || !validHexID(restore, 12)) {
		return "", errRelayHostObservationDenied
	}
	return volume, nil
}

// Mirrors the managed Windows installation ACL for read-only control files
// and the volume's existing LocalService data rights.
func verifyWindowsRelayInstalledFileSecurity(handle windows.Handle, data bool) bool {
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil || (!owner.IsWellKnown(windows.WinLocalSystemSid) && !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid)) {
		return false
	}
	control, _, err := descriptor.Control()
	acl, _, aclErr := descriptor.DACL()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 || aclErr != nil || acl == nil || acl.AceCount != 3 {
		return false
	}
	const full = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1ff
	const localRead = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE
	const localData = 0x001301bf
	var system, administrators, localService bool
	for index := uint32(0); index < uint32(acl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, index, &ace); err != nil || ace == nil ||
			ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
			(ace.Header.AceFlags != 0 && ace.Header.AceFlags != windows.CONTAINER_INHERIT_ACE|windows.OBJECT_INHERIT_ACE) ||
			int(ace.Header.AceSize) < int(unsafe.Offsetof(ace.SidStart))+8 {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsValid() || int(ace.Header.AceSize) != int(unsafe.Offsetof(ace.SidStart))+sid.Len() {
			return false
		}
		switch {
		case sid.IsWellKnown(windows.WinLocalSystemSid):
			system = ace.Mask == full || ace.Mask == windows.GENERIC_ALL
		case sid.IsWellKnown(windows.WinBuiltinAdministratorsSid):
			administrators = ace.Mask == full || ace.Mask == windows.GENERIC_ALL
		case sid.IsWellKnown(windows.WinLocalServiceSid):
			localService = data && ace.Mask == localData || !data && (ace.Mask == localRead || ace.Mask == windows.GENERIC_READ|windows.GENERIC_EXECUTE)
		default:
			return false
		}
	}
	return system && administrators && localService
}
