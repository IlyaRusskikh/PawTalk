package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var errWindowsRelayCommunityDiscovery = errors.New("ordinary Community Server Host discovery could not be published")

const windowsRelayCommunityDiscoveryFile = "relay-host-discovery-v1.json"

type windowsRelayCommunityDiscovery struct {
	host      *windowsRelayCommunityHostPipe
	file      windows.Handle // exact published file identity, retained until endpoint exit
	path      string
	runtimeID string
	identity  windows.ByHandleFileInformation
	owner     *windows.SID
	reader    *windows.SID
}

func windowsRelayCommunityDiscoveryPath(root string) string {
	return filepath.Join(root, "var", "lib", "pawtalk-manager", windowsRelayCommunityDiscoveryFile)
}

// The production entry point is not called until the ordinary SCM child and
// its protected Manager root have been enrolled and independently qualified.
// A stale fixed discovery file blocks publication; no old runtime is adopted.
func publishWindowsRelayCommunityDiscovery(host *windowsRelayCommunityHostPipe) (*windowsRelayCommunityDiscovery, error) {
	if host == nil || host.process == nil || host.transport == nil ||
		!windowsRelayExistingParkRoot(host.process.root) || !host.process.live() ||
		host.transport.root != host.process.root {
		return nil, errWindowsRelayCommunityDiscovery
	}
	owner, err := localWindowsRelaySystem()
	if err != nil {
		return nil, errWindowsRelayCommunityDiscovery
	}
	service, err := windowsRelayParkServiceSID(host.process.root)
	if err != nil || host.process.service == nil || !host.process.service.Equals(service) {
		return nil, errWindowsRelayCommunityDiscovery
	}
	return publishWindowsRelayCommunityDiscoveryForIdentity(
		windowsRelayCommunityDiscoveryPath(host.process.root), host, owner, service)
}

// The identity-injected primitive is used only by native tests. Production
// always obtains SYSTEM and the exact installed Server service SID above.
func publishWindowsRelayCommunityDiscoveryForIdentity(path string, host *windowsRelayCommunityHostPipe,
	owner, reader *windows.SID) (_ *windowsRelayCommunityDiscovery, result error) {
	if host == nil || host.process == nil || host.transport == nil || !host.process.live() ||
		host.transport.pid != host.process.serverPID || !host.transport.matchesPinnedProcess() ||
		owner == nil || reader == nil || !filepath.IsAbs(path) ||
		!strings.HasPrefix(host.transport.name, windowsRelayPipePrefix) ||
		!windowsRelayLaunchHex(strings.TrimPrefix(host.transport.name, windowsRelayPipePrefix), 32) {
		return nil, errWindowsRelayCommunityDiscovery
	}
	path, err := windowsRelayCanonicalDiscoveryPath(path)
	if err != nil {
		return nil, errors.Join(errWindowsRelayCommunityDiscovery, err)
	}
	var runtimeNonce [32]byte
	var tempNonce [16]byte
	if _, err := rand.Read(runtimeNonce[:]); err != nil || runtimeNonce == [32]byte{} {
		return nil, errWindowsRelayCommunityDiscovery
	}
	if _, err := rand.Read(tempNonce[:]); err != nil {
		return nil, errWindowsRelayCommunityDiscovery
	}
	runtimeID := hex.EncodeToString(runtimeNonce[:])
	body, err := json.Marshal(struct {
		SchemaVersion     string `json:"schemaVersion"`
		ServerPID         string `json:"serverPID"`
		PipeName          string `json:"pipeName"`
		RuntimeInstanceID string `json:"runtimeInstanceID"`
	}{"1", strconv.FormatUint(uint64(host.process.serverPID), 10), host.transport.name, runtimeID})
	if err != nil || len(body) > 512 {
		return nil, errWindowsRelayCommunityDiscovery
	}
	descriptor, err := windows.SecurityDescriptorFromString("O:" + owner.String() +
		"D:P(A;;FA;;;" + owner.String() + ")(A;;FR;;;" + reader.String() + ")")
	if err != nil {
		return nil, errWindowsRelayCommunityDiscovery
	}
	security := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	tempPath := path + "." + hex.EncodeToString(tempNonce[:]) + ".tmp"
	file, err := windows.CreateFile(wide(tempPath), windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE, &security, windows.CREATE_NEW,
		windows.FILE_FLAG_WRITE_THROUGH|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, errors.Join(errWindowsRelayCommunityDiscovery, err)
	}
	published := false
	defer func() {
		if !published && file != 0 {
			_ = windowsRelayCommunityDeleteHandle(file)
		}
	}()
	if err := windowsRelayCommunityDiscoveryFileQualification(file, tempPath, owner, reader); err != nil {
		return nil, errors.Join(errWindowsRelayCommunityDiscovery, err)
	}
	var written uint32
	if err := windows.WriteFile(file, body, &written, nil); err != nil || written != uint32(len(body)) {
		return nil, errors.Join(errWindowsRelayCommunityDiscovery, err)
	}
	if err := windows.FlushFileBuffers(file); err != nil || !host.process.live() {
		return nil, errWindowsRelayCommunityDiscovery
	}
	// No REPLACE_EXISTING: a stale or competing runtime remains closed until
	// an explicit, independently verified cleanup. Readers see a whole file.
	if err := windows.MoveFileEx(wide(tempPath), wide(path), windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return nil, errors.Join(errWindowsRelayCommunityDiscovery, err)
	}
	if err := windowsRelayCommunityDiscoveryFileQualification(file, path, owner, reader); err != nil || !host.process.live() {
		return nil, errors.Join(errWindowsRelayCommunityDiscovery, err)
	}
	var identity windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(file, &identity) != nil {
		return nil, errWindowsRelayCommunityDiscovery
	}
	if err := windows.CloseHandle(file); err != nil {
		file = 0
		return nil, errors.Join(errWindowsRelayCommunityDiscovery, err)
	}
	file = 0
	// Retain a read-only identity handle. A DELETE-access handle would block
	// ordinary Go os.ReadFile clients, which do not share delete access.
	pin, err := windows.CreateFile(wide(path), windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, errors.Join(errWindowsRelayCommunityDiscovery, err)
	}
	var latest windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(pin, &latest) != nil || !windowsRelayCommunitySameFile(identity, latest) ||
		windowsRelayCommunityDiscoveryFileQualification(pin, path, owner, reader) != nil || !host.process.live() {
		windows.CloseHandle(pin)
		return nil, errWindowsRelayCommunityDiscovery
	}
	published = true
	return &windowsRelayCommunityDiscovery{host: host, file: pin, path: path, runtimeID: runtimeID,
		identity: identity, owner: owner, reader: reader}, nil
}

func windowsRelayCommunitySameFile(a, b windows.ByHandleFileInformation) bool {
	return a.VolumeSerialNumber == b.VolumeSerialNumber && a.FileIndexHigh == b.FileIndexHigh &&
		a.FileIndexLow == b.FileIndexLow && a.NumberOfLinks == 1 && b.NumberOfLinks == 1
}

func windowsRelayCanonicalDiscoveryPath(path string) (string, error) {
	parent := filepath.Dir(path)
	handle, err := windows.CreateFile(wide(parent), windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(handle)
	canonical, _ := windowsRelayFinalLaunchPath(handle, parent, true)
	if canonical == "" {
		return "", errWindowsRelayCommunityDiscovery
	}
	return filepath.Join(canonical, filepath.Base(path)), nil
}

func windowsRelayCommunityDiscoveryFileQualification(file windows.Handle, path string, owner, reader *windows.SID) error {
	var info windows.ByHandleFileInformation
	var fs [16]uint16
	kind, err := windows.GetFileType(file)
	if err != nil || kind != windows.FILE_TYPE_DISK {
		return errors.New("discovery is not a disk file")
	}
	_, exact := windowsRelayFinalLaunchPath(file, path, false)
	if !exact {
		return errors.New("discovery file path changed")
	}
	if windows.GetFileInformationByHandle(file, &info) != nil || info.NumberOfLinks != 1 ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return errors.New("discovery file is linked or redirected")
	}
	if windows.GetVolumeInformationByHandle(file, nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))) != nil ||
		windows.UTF16ToString(fs[:]) != "NTFS" {
		return errors.New("discovery file is not on NTFS")
	}
	if !windowsRelaySCMFenceSecurity(file, owner, reader) {
		return errors.New("discovery file owner or ACL changed")
	}
	return nil
}

func windowsRelayCommunityDeleteHandle(file windows.Handle) error {
	if file == 0 {
		return nil
	}
	// FILE_DISPOSITION_INFO.DeleteFile is a Win32 BOOL, not a byte.
	disposition := uint32(1)
	err := windows.SetFileInformationByHandle(file, windows.FileDispositionInfo,
		(*byte)(unsafe.Pointer(&disposition)), uint32(unsafe.Sizeof(disposition)))
	return errors.Join(err, windows.CloseHandle(file))
}

func (published *windowsRelayCommunityDiscovery) close() error {
	if published == nil || published.file == 0 {
		return nil
	}
	if published.host != nil {
		published.host.close()
	}
	file := published.file
	published.file = 0
	if err := windows.CloseHandle(file); err != nil {
		return err
	}
	remove, err := windows.CreateFile(wide(published.path), windows.DELETE|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err // a stale discovery is not authority; later startup stays closed
	}
	var actual windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(remove, &actual) != nil ||
		!windowsRelayCommunitySameFile(published.identity, actual) ||
		windowsRelayCommunityDiscoveryFileQualification(remove, published.path, published.owner, published.reader) != nil {
		windows.CloseHandle(remove)
		return errWindowsRelayCommunityDiscovery
	}
	return windowsRelayCommunityDeleteHandle(remove)
}

func (published *windowsRelayCommunityDiscovery) serve(ctx context.Context,
	handle func(context.Context, []byte, func() bool) ([]byte, error)) (result error) {
	return published.serveWithComplete(ctx, handle, nil)
}

func (published *windowsRelayCommunityDiscovery) serveWithComplete(ctx context.Context,
	handle func(context.Context, []byte, func() bool) ([]byte, error), exchangeComplete func()) (result error) {
	if published == nil || published.file == 0 || published.host == nil {
		return errWindowsRelayCommunityDiscovery
	}
	defer func() { result = errors.Join(result, published.close()) }()
	return published.host.serveWithComplete(ctx, handle, exchangeComplete)
}
