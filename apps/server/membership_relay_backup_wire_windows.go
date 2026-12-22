package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// On Windows only the authenticated installed owner can supply the two
// inherited capabilities. Stock and unscoped launch paths cannot opt in.
func startStandaloneRelayCheckpoint(_ context.Context, _ relayDeviceMailbox, configured *relayCheckpointWirePolicy) (func(), error) {
	if configured != nil {
		return nil, errRelayCheckpointWireDenied
	}
	return func() {}, nil
}

func qualifyWindowsRelayCheckpoint(policy standaloneRelayPolicy, stateBinding string) (relayCheckpointWirePolicy, error) {
	configured := policy.checkpoint
	if configured == nil || !validHexID(stateBinding, 64) ||
		(configured.stateBinding != "" && configured.stateBinding != stateBinding) ||
		!configured.retainUntilRelease || configured.requirePaused == nil ||
		configured.maxBrokerBytes <= 0 || configured.maxBrokerBytes > relayHostSafeInteger ||
		policy.attachments == nil || policy.attachments.limits.MaxReservations > configured.maxAttachments {
		return relayCheckpointWirePolicy{}, errRelayCheckpointWireDenied
	}
	_, bounded := relayCheckpointReplyLimit(configured.maxAttachments)
	if !bounded || (!policy.embeddedBroker && !windowsRelayCanCheckpointBroker(policy.broker)) ||
		(policy.embeddedBroker && policy.broker != nil) {
		return relayCheckpointWirePolicy{}, errRelayCheckpointWireDenied
	}
	qualified := *configured
	qualified.stateBinding = stateBinding
	return qualified, nil
}

func windowsRelayCanCheckpointBroker(broker relayDeviceBroker) bool {
	_, staged := broker.(relayBrokerCheckpointProvider)
	_, retained := broker.(relayFinalBrokerCheckpointProvider)
	return staged && retained
}

type windowsRelayCheckpoint struct {
	stream *os.File
	pin    *os.File
	stage  *os.Root
	// Managed capacity can open multiple policy revisions in one Server
	// process. Keep the qualified stream's Windows poll registration alive.
	reusable bool
}

func openWindowsRelayCheckpoint(root, runtimeID string, pipe, inheritedStage windows.Handle, owner *windows.SID) (_ *windowsRelayCheckpoint, result error) {
	if !validHexID(runtimeID, 32) || pipe == 0 || pipe == windows.InvalidHandle ||
		!windowsRelayCheckpointStageMatches(inheritedStage, 0) || owner == nil {
		return nil, errRelayCheckpointWireDenied
	}
	path := filepath.Join(root, "var", "lib", "pawtalk-manager", "relay-checkpoint-stage-"+runtimeID)
	pin, err := openWindowsRelayPinnedObject(path, true)
	if err != nil {
		return nil, errRelayCheckpointWireDenied
	}
	checkpoint := &windowsRelayCheckpoint{pin: pin}
	defer func() {
		if result != nil {
			checkpoint.close()
		}
	}()
	var inherited, pinned windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(inheritedStage, &inherited) != nil ||
		windows.GetFileInformationByHandle(windows.Handle(pin.Fd()), &pinned) != nil ||
		inherited.VolumeSerialNumber != pinned.VolumeSerialNumber || inherited.FileIndexHigh != pinned.FileIndexHigh ||
		inherited.FileIndexLow != pinned.FileIndexLow || !windowsRelayCheckpointStageSecurity(inheritedStage, owner, root) {
		return nil, errRelayCheckpointWireDenied
	}
	checkpoint.stage, err = os.OpenRoot(path)
	if err != nil || checkRelaySQLiteCheckpointDirectory(checkpoint.stage) != nil {
		return nil, errRelayCheckpointWireDenied
	}
	process := windows.CurrentProcess()
	var stream windows.Handle
	if windows.DuplicateHandle(process, pipe, process, &stream, 0, false, windows.DUPLICATE_SAME_ACCESS) != nil {
		return nil, errRelayCheckpointWireDenied
	}
	checkpoint.stream = os.NewFile(uintptr(stream), "relay-checkpoint")
	if checkpoint.stream == nil {
		_ = windows.CloseHandle(stream)
		return nil, errRelayCheckpointWireDenied
	}
	if err := checkpoint.stream.SetDeadline(time.Time{}); err != nil {
		return nil, errRelayCheckpointWireDenied
	}
	return checkpoint, nil
}

func windowsRelayCheckpointStageSecurity(handle windows.Handle, owner *windows.SID, root string) bool {
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	actual, _, ownerErr := descriptor.Owner()
	control, _, controlErr := descriptor.Control()
	acl, _, aclErr := descriptor.DACL()
	if ownerErr != nil || actual == nil || !actual.Equals(owner) || controlErr != nil ||
		control&windows.SE_DACL_PROTECTED == 0 || aclErr != nil || acl == nil {
		return false
	}
	var service *windows.SID
	wantACEs := uint16(1)
	if owner.IsWellKnown(windows.WinLocalSystemSid) {
		// Match the scoped Windows Manager service name for this installation.
		nameHash := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(root))))
		service, _, _, err = windows.LookupSID("", `NT SERVICE\PawTalkServer-`+hex.EncodeToString(nameHash[:4]))
		if err != nil {
			return false
		}
		wantACEs = 3
	}
	if acl.AceCount != wantACEs {
		return false
	}
	const inherit = windows.CONTAINER_INHERIT_ACE | windows.OBJECT_INHERIT_ACE
	const full = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1ff
	var ownerACE, serviceRoot, serviceChildren uint16
	for index := uint32(0); index < uint32(acl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		const sidOffset = int(unsafe.Offsetof(windows.ACCESS_ALLOWED_ACE{}.SidStart))
		if windows.GetAce(acl, index, &ace) != nil || ace == nil ||
			ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || int(ace.Header.AceSize) < sidOffset+8 {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsValid() || int(ace.Header.AceSize) != sidOffset+sid.Len() {
			return false
		}
		switch {
		case sid.Equals(owner) && ace.Header.AceFlags == inherit && ace.Mask == full:
			ownerACE++
		case service != nil && sid.Equals(service) && ace.Header.AceFlags == 0 && ace.Mask == 0x001201bf:
			serviceRoot++
		case service != nil && sid.Equals(service) && ace.Header.AceFlags == inherit|windows.INHERIT_ONLY_ACE && ace.Mask == 0x001301ff:
			serviceChildren++
		default:
			return false
		}
	}
	return ownerACE == 1 && (service == nil || serviceRoot == 1 && serviceChildren == 1)
}

func (checkpoint *windowsRelayCheckpoint) close() {
	if checkpoint.stream != nil {
		_ = checkpoint.stream.Close()
	}
	if checkpoint.stage != nil {
		_ = checkpoint.stage.Close()
	}
	_ = checkpoint.pin.Close()
}

func (checkpoint *windowsRelayCheckpoint) start(ctx context.Context, mailbox relayDeviceMailbox, policy relayCheckpointWirePolicy) func() {
	policy.terminalOnly = true
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if !checkpoint.reusable {
			defer checkpoint.close()
		}
		deadlineDone := make(chan struct{})
		stopDeadline := context.AfterFunc(ctx, func() {
			_ = checkpoint.stream.SetDeadline(time.Now())
			close(deadlineDone)
		})
		defer func() {
			if !stopDeadline() {
				<-deadlineDone
			}
		}()
		var trigger [1]byte
		if _, err := io.ReadFull(checkpoint.stream, trigger[:]); err != nil || trigger[0] != 1 || ctx.Err() != nil {
			return
		}
		if err := serveRelayCheckpointCapture(ctx, checkpoint.stream, mailbox, checkpoint.stage, policy); err != nil && ctx.Err() == nil {
			log.Print("DM Relay checkpoint exchange ended without confirmation.")
		}
	}()
	return func() {
		cancel()
		<-done
	}
}
