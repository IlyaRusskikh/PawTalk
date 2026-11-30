package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// JetStream opens files by path. Keep the canonical NTFS namespace and the
// exclusive writer token pinned for as long as the broker can access it.
type windowsRelayBrokerLease struct {
	path   string
	pins   []*os.File
	writer windows.Handle
}

func (lease *windowsRelayBrokerLease) close() {
	if lease.writer != 0 {
		_ = windows.CloseHandle(lease.writer)
		lease.writer = 0
	}
	for index := len(lease.pins) - 1; index >= 0; index-- {
		_ = lease.pins[index].Close()
	}
	lease.pins = nil
}

func openWindowsRelayBrokerLease(root, roomDir string, binding relayHostBinding,
	inherited windows.Handle, owner *windows.SID) (_ *windowsRelayBrokerLease, result error) {
	if !binding.valid() || !filepath.IsAbs(roomDir) || filepath.Clean(roomDir) != roomDir ||
		inherited == 0 || owner == nil || !windowsRelayCheckpointStageSecurity(inherited, owner, root) {
		return nil, fmt.Errorf("Windows Relay broker directory policy: %w", errRelayHostObservationDenied)
	}
	// Keep the live broker out of the Community room export. Its separate
	// checkpoint is bound to the installed volume as well as the generation.
	path := windowsRelayInstalledBrokerPath(root, roomDir, binding)
	lease := &windowsRelayBrokerLease{path: path}
	defer func() {
		if result != nil {
			lease.close()
		}
	}()
	var directories []string
	for directory := path; directory != filepath.Dir(directory); directory = filepath.Dir(directory) {
		directories = append(directories, directory)
	}
	// The Manager must still be able to replace Host Anchor records inside
	// these directories. Read/write sharing permits those atomic child writes,
	// while each pinned directory excludes deletion or replacement.
	for index := len(directories) - 1; index >= 0; index-- {
		pin, err := openWindowsRelayPinnedObject(directories[index], true)
		if err != nil {
			return nil, fmt.Errorf("pin Windows Relay broker namespace: %w", err)
		}
		lease.pins = append(lease.pins, pin)
	}
	if len(lease.pins) == 0 || !sameWindowsRelayBrokerDirectory(inherited, windows.Handle(lease.pins[len(lease.pins)-1].Fd())) {
		return nil, fmt.Errorf("Windows Relay broker directory identity: %w", errRelayHostObservationDenied)
	}
	name, err := windows.UTF16PtrFromString(filepath.Join(path, ".pawtalk-writer"))
	if err != nil {
		return nil, errRelayHostObservationDenied
	}
	writer, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil,
		windows.OPEN_ALWAYS, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, fmt.Errorf("claim Windows Relay broker writer: %w (%v)", errRelayHostObservationDenied, err)
	}
	lease.writer = writer
	var info windows.ByHandleFileInformation
	if kind, err := windows.GetFileType(writer); err != nil || kind != windows.FILE_TYPE_DISK ||
		windows.GetFileInformationByHandle(writer, &info) != nil || info.NumberOfLinks != 1 ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return nil, errRelayHostObservationDenied
	}
	return lease, nil
}

func windowsRelayInstalledBrokerPath(root, roomDir string, binding relayHostBinding) string {
	key := sha256.Sum256([]byte(binding.RelayID + ":" + binding.Generation + ":" + strings.ToLower(filepath.Base(roomDir))))
	return filepath.Join(root, "var", "lib", "pawtalk-manager", "relay-broker-"+hex.EncodeToString(key[:]))
}

func sameWindowsRelayBrokerDirectory(a, b windows.Handle) bool {
	var first, second windows.ByHandleFileInformation
	return windows.GetFileInformationByHandle(a, &first) == nil && windows.GetFileInformationByHandle(b, &second) == nil &&
		first.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) == windows.FILE_ATTRIBUTE_DIRECTORY &&
		first.VolumeSerialNumber == second.VolumeSerialNumber && first.FileIndexHigh == second.FileIndexHigh && first.FileIndexLow == second.FileIndexLow
}
