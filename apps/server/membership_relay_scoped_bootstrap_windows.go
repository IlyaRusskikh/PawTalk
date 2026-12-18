package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"unsafe"

	"golang.org/x/sys/windows"
)

const relayWindowsScopedBootstrapMagic = "PTRLYW03"
const relayWindowsCheckpointBootstrapMagic = "PTRLYW04"
const relayWindowsBrokerBootstrapMagic = "PTRLYW05"
const relayWindowsScopedBootstrapPolicy = "pawtalk-relay-v1"
const relayWindowsScopedBootstrapMetadataLimit = 2048
const relayWindowsScopedBootstrapHandleBytes = 72
const relayWindowsScopedBootstrapHeaderBytes = relayWindowsScopedBootstrapHandleBytes + 2
const relayWindowsCheckpointBootstrapHandleBytes = relayWindowsScopedBootstrapHandleBytes + 16
const relayWindowsCheckpointBootstrapHeaderBytes = relayWindowsCheckpointBootstrapHandleBytes + 2
const relayWindowsBrokerBootstrapHandleBytes = relayWindowsCheckpointBootstrapHandleBytes + 8
const relayWindowsBrokerBootstrapHeaderBytes = relayWindowsBrokerBootstrapHandleBytes + 2

type relayWindowsScopedBootstrapMetadata struct {
	relayHostBinding
	Genesis      string `json:"genesis"`
	Policy       string `json:"policy"`
	StateBinding string `json:"stateBinding"`
}

type relayWindowsScopedBootstrap struct {
	relayWindowsBootstrap
	metadata                        relayWindowsScopedBootstrapMetadata
	checkpointPipe, checkpointStage windows.Handle
	brokerDirectory                 windows.Handle
}

func (bootstrap *relayWindowsScopedBootstrap) close() {
	for _, handle := range []windows.Handle{bootstrap.checkpointPipe, bootstrap.checkpointStage, bootstrap.brokerDirectory} {
		if handle != 0 {
			_ = windows.CloseHandle(handle)
		}
	}
	bootstrap.checkpointPipe, bootstrap.checkpointStage, bootstrap.brokerDirectory = 0, 0, 0
	bootstrap.relayWindowsBootstrap.close()
	bootstrap.manager, bootstrap.payload = 0, 0
}

func windowsRelayScopedBootstrapDACL(descriptor *windows.SECURITY_DESCRIPTOR, owner *windows.SID) bool {
	control, _, err := descriptor.Control()
	acl, _, aclErr := descriptor.DACL()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 || aclErr != nil || acl == nil || acl.AceCount != 1 {
		return false
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	const fileAllAccess = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1ff
	return windows.GetAce(acl, 0, &ace) == nil && ace != nil &&
		ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE && ace.Header.AceFlags == 0 &&
		int(ace.Header.AceSize) == int(unsafe.Offsetof(ace.SidStart))+owner.Len() &&
		(ace.Mask == windows.GENERIC_ALL || ace.Mask == fileAllAccess) && (*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(owner)
}

func decodeWindowsRelayScopedBootstrap(wire []byte) (relayWindowsScopedBootstrapMetadata, error) {
	denied := relayWindowsScopedBootstrapMetadata{}
	if len(wire) < relayWindowsScopedBootstrapHeaderBytes {
		return denied, errRelayHostObservationDenied
	}
	header := relayWindowsScopedBootstrapHeaderBytes
	switch string(wire[:8]) {
	case relayWindowsScopedBootstrapMagic:
	case relayWindowsCheckpointBootstrapMagic:
		header = relayWindowsCheckpointBootstrapHeaderBytes
	case relayWindowsBrokerBootstrapMagic:
		header = relayWindowsBrokerBootstrapHeaderBytes
	default:
		return denied, errRelayHostObservationDenied
	}
	if len(wire) < header {
		return denied, errRelayHostObservationDenied
	}
	length := int(binary.BigEndian.Uint16(wire[header-2 : header]))
	if length == 0 || length > relayWindowsScopedBootstrapMetadataLimit || len(wire) != header+length {
		return denied, errRelayHostObservationDenied
	}
	raw := wire[header:]
	var metadata relayWindowsScopedBootstrapMetadata
	if err := json.Unmarshal(raw, &metadata); err != nil || !metadata.relayHostBinding.valid() ||
		(metadata.Genesis != "" && !validHexID(metadata.Genesis, 64)) || metadata.Policy != relayWindowsScopedBootstrapPolicy ||
		!validHexID(metadata.StateBinding, 64) {
		return denied, errRelayHostObservationDenied
	}
	canonical, err := json.Marshal(metadata)
	if err != nil || !bytes.Equal(raw, canonical) {
		return denied, errRelayHostObservationDenied
	}
	return metadata, nil
}

var relayWindowsGetNamedPipeHandleState = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetNamedPipeHandleStateW")

func windowsRelayCheckpointPipeMatches(pipe, manager windows.Handle, owner *windows.SID) bool {
	processID, err := windows.GetProcessId(manager)
	return err == nil && windowsRelayCheckpointPipeMatchesPID(pipe, processID, owner)
}

func windowsRelayCheckpointPipeMatchesPID(pipe windows.Handle, processID uint32, owner *windows.SID) bool {
	kind, kindErr := windows.GetFileType(pipe)
	var serverID, pipeFlags uint32
	const serverEnd, messageType = 1, 4
	if processID <= 1 || owner == nil || !owner.IsValid() || kindErr != nil || kind != windows.FILE_TYPE_PIPE ||
		windows.GetNamedPipeServerProcessId(pipe, &serverID) != nil || serverID != processID ||
		windows.GetNamedPipeInfo(pipe, &pipeFlags, nil, nil, nil) != nil || pipeFlags&(serverEnd|messageType) != 0 {
		return false
	}
	var pipeState uint32
	ok, _, _ := relayWindowsGetNamedPipeHandleState.Call(uintptr(pipe), uintptr(unsafe.Pointer(&pipeState)), 0, 0, 0, 0, 0)
	const nowait, readModeMessage = 1, 2
	if ok == 0 || pipeState&(nowait|readModeMessage) != 0 {
		return false
	}
	var mode uint32
	const fileModeInformation, synchronousIO = 16, 0x30
	if err := windows.NtQueryInformationFile(pipe, &windows.IO_STATUS_BLOCK{},
		(*byte)(unsafe.Pointer(&mode)), uint32(unsafe.Sizeof(mode)), fileModeInformation); err != nil || mode&synchronousIO != 0 {
		return false
	}
	descriptor, err := windows.GetSecurityInfo(pipe, windows.SE_KERNEL_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	actual, _, err := descriptor.Owner()
	return err == nil && actual != nil && actual.Equals(owner) && windowsRelayScopedBootstrapDACL(descriptor, owner)
}

func windowsRelayCheckpointStageMatches(stage, payload windows.Handle) bool {
	kind, err := windows.GetFileType(stage)
	var info windows.ByHandleFileInformation
	if err != nil || kind != windows.FILE_TYPE_DISK || windows.GetFileInformationByHandle(stage, &info) != nil ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != windows.FILE_ATTRIBUTE_DIRECTORY ||
		info.FileIndexHigh == 0 && info.FileIndexLow == 0 {
		return false
	}
	if payload == 0 {
		return true
	}
	var other windows.ByHandleFileInformation
	return windows.GetFileInformationByHandle(payload, &other) == nil &&
		(info.VolumeSerialNumber != other.VolumeSerialNumber || info.FileIndexHigh != other.FileIndexHigh ||
			info.FileIndexLow != other.FileIndexLow)
}

func (bootstrap *relayWindowsScopedBootstrap) takeCheckpointHandles(wire []byte, inherited windows.Handle, owner *windows.SID) error {
	pipeValue, stageValue := binary.BigEndian.Uint64(wire[:8]), binary.BigEndian.Uint64(wire[8:16])
	pipe, stage := windows.Handle(pipeValue), windows.Handle(stageValue)
	if uint64(pipe) != pipeValue || uint64(stage) != stageValue || pipe == stage {
		return errRelayHostObservationDenied
	}
	for _, handle := range []windows.Handle{pipe, stage} {
		if handle == 0 || handle == windows.InvalidHandle || handle == inherited || handle == bootstrap.manager ||
			handle == bootstrap.payload || !relayWindowsHandleInherited(handle) {
			return errRelayHostObservationDenied
		}
	}
	if !windowsRelayCheckpointPipeMatches(pipe, bootstrap.manager, owner) || !windowsRelayCheckpointStageMatches(stage, bootstrap.payload) {
		return errRelayHostObservationDenied
	}
	if windows.SetHandleInformation(pipe, windows.HANDLE_FLAG_INHERIT, 0) != nil {
		return errRelayHostObservationDenied
	}
	bootstrap.checkpointPipe = pipe
	if windows.SetHandleInformation(stage, windows.HANDLE_FLAG_INHERIT, 0) != nil {
		return errRelayHostObservationDenied
	}
	bootstrap.checkpointStage = stage
	return nil
}

func (bootstrap *relayWindowsScopedBootstrap) takeBrokerDirectory(wire []byte, inherited windows.Handle) error {
	value := binary.BigEndian.Uint64(wire)
	handle := windows.Handle(value)
	if uint64(handle) != value || handle == 0 || handle == windows.InvalidHandle || handle == inherited ||
		handle == bootstrap.manager || handle == bootstrap.checkpointPipe || !relayWindowsHandleInherited(handle) ||
		!windowsRelayCheckpointStageMatches(handle, bootstrap.payload) ||
		!windowsRelayCheckpointStageMatches(handle, bootstrap.checkpointStage) ||
		windows.SetHandleInformation(handle, windows.HANDLE_FLAG_INHERIT, 0) != nil {
		return errRelayHostObservationDenied
	}
	bootstrap.brokerDirectory = handle
	return nil
}

// Callers still compare the state binding with qualified installed state and
// authenticate the exact Manager named-pipe peer before opening the writer.
func readWindowsRelayScopedBootstrap(inherited windows.Handle, owner *windows.SID) (relayWindowsScopedBootstrap, error) {
	denied := relayWindowsScopedBootstrap{}
	source, err := openWindowsRelayBootstrapSource(inherited, owner, true)
	if err != nil {
		return denied, err
	}
	defer source.Close()
	var wire [relayWindowsBrokerBootstrapHeaderBytes + relayWindowsScopedBootstrapMetadataLimit + 1]byte
	defer clear(wire[:])
	n, err := io.ReadFull(source, wire[:])
	if err != io.ErrUnexpectedEOF {
		return denied, errRelayHostObservationDenied
	}
	metadata, err := decodeWindowsRelayScopedBootstrap(wire[:n])
	if err != nil {
		return denied, err
	}
	bootstrap, err := takeWindowsRelayBootstrapHandles(inherited, owner, wire[:relayWindowsScopedBootstrapHandleBytes], true)
	if err != nil {
		return denied, err
	}
	result := relayWindowsScopedBootstrap{relayWindowsBootstrap: bootstrap, metadata: metadata}
	claimed := false
	defer func() {
		if !claimed {
			result.close()
		}
		clear(bootstrap.secret[:])
		clear(result.secret[:])
	}()
	if bootstrap.payload != 0 && !windowsRelayPayloadMatchesScope(bootstrap.payload, metadata.relayHostBinding) {
		return denied, errRelayHostObservationDenied
	}
	version := string(wire[:8])
	if version != relayWindowsScopedBootstrapMagic &&
		result.takeCheckpointHandles(wire[relayWindowsScopedBootstrapHandleBytes:relayWindowsCheckpointBootstrapHandleBytes], inherited, owner) != nil {
		return denied, errRelayHostObservationDenied
	}
	if version == relayWindowsBrokerBootstrapMagic && (bootstrap.payload == 0 ||
		result.takeBrokerDirectory(wire[relayWindowsCheckpointBootstrapHandleBytes:relayWindowsBrokerBootstrapHandleBytes], inherited) != nil) {
		return denied, errRelayHostObservationDenied
	}
	state, err := windows.WaitForSingleObject(bootstrap.manager, 0)
	if err != nil || state != uint32(windows.WAIT_TIMEOUT) {
		return denied, errRelayHostObservationDenied
	}
	claimed = true
	return result, nil
}
