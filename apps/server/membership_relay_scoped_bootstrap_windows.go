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
const relayWindowsScopedBootstrapPolicy = "pawtalk-relay-v1"
const relayWindowsScopedBootstrapMetadataLimit = 2048
const relayWindowsScopedBootstrapHandleBytes = 72
const relayWindowsScopedBootstrapHeaderBytes = relayWindowsScopedBootstrapHandleBytes + 2

type relayWindowsScopedBootstrapMetadata struct {
	relayHostBinding
	Genesis      string `json:"genesis"`
	Policy       string `json:"policy"`
	StateBinding string `json:"stateBinding"`
}

type relayWindowsScopedBootstrap struct {
	relayWindowsBootstrap
	metadata relayWindowsScopedBootstrapMetadata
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
	if len(wire) < relayWindowsScopedBootstrapHeaderBytes || string(wire[:8]) != relayWindowsScopedBootstrapMagic {
		return denied, errRelayHostObservationDenied
	}
	length := int(binary.BigEndian.Uint16(wire[relayWindowsScopedBootstrapHandleBytes:relayWindowsScopedBootstrapHeaderBytes]))
	if length == 0 || length > relayWindowsScopedBootstrapMetadataLimit || len(wire) != relayWindowsScopedBootstrapHeaderBytes+length {
		return denied, errRelayHostObservationDenied
	}
	raw := wire[relayWindowsScopedBootstrapHeaderBytes:]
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

// Callers still compare the state binding with qualified installed state and
// authenticate the exact Manager named-pipe peer before opening the writer.
func readWindowsRelayScopedBootstrap(inherited windows.Handle, owner *windows.SID) (relayWindowsScopedBootstrap, error) {
	denied := relayWindowsScopedBootstrap{}
	source, err := openWindowsRelayBootstrapSource(inherited, owner, true)
	if err != nil {
		return denied, err
	}
	defer source.Close()
	var wire [relayWindowsScopedBootstrapHeaderBytes + relayWindowsScopedBootstrapMetadataLimit + 1]byte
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
	defer clear(bootstrap.secret[:])
	state, err := windows.WaitForSingleObject(bootstrap.manager, 0)
	if err != nil || state != uint32(windows.WAIT_TIMEOUT) ||
		(bootstrap.payload != 0 && !windowsRelayPayloadMatchesScope(bootstrap.payload, metadata.relayHostBinding)) {
		if bootstrap.payload != 0 {
			_ = windows.CloseHandle(bootstrap.payload)
		}
		_ = windows.CloseHandle(bootstrap.manager)
		return denied, errRelayHostObservationDenied
	}
	return relayWindowsScopedBootstrap{relayWindowsBootstrap: bootstrap, metadata: metadata}, nil
}

// The trusted launch owner provides the expected scope independently from the
// handoff. A structurally valid inherited frame alone cannot select state.
func readQualifiedWindowsRelayScopedBootstrap(inherited windows.Handle, owner *windows.SID,
	expected relayWindowsScopedBootstrapMetadata) (relayWindowsScopedBootstrap, error) {
	bootstrap, err := readWindowsRelayScopedBootstrap(inherited, owner)
	if err != nil {
		return relayWindowsScopedBootstrap{}, err
	}
	if bootstrap.metadata != expected {
		bootstrap.relayWindowsBootstrap.close()
		return relayWindowsScopedBootstrap{}, errRelayHostObservationDenied
	}
	return bootstrap, nil
}
