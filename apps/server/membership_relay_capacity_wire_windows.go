package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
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

// EAR-23 ordinary Windows capacity transport prerequisite. The managed ordinary
// Server uses it for observation; the discovery and transport never authorize
// OPEN: the later C/S verifier must check the Host authority itself.
var errRelayWindowsCapacityWire = errors.New("unqualified Windows Relay capacity Host channel")

type relayWindowsCapacityStage string

func (stage relayWindowsCapacityStage) Error() string { return string(stage) }

const (
	errRelayWindowsCapacityRoot      relayWindowsCapacityStage = "CAPACITY_ROOT_UNVERIFIED"
	errRelayWindowsCapacityService   relayWindowsCapacityStage = "CAPACITY_SERVICE_UNVERIFIED"
	errRelayWindowsCapacityDiscovery relayWindowsCapacityStage = "CAPACITY_DISCOVERY_UNVERIFIED"
	errRelayWindowsCapacityPipe      relayWindowsCapacityStage = "CAPACITY_PIPE_UNVERIFIED"
)

const relayWindowsCapacityDiscoveryFile = "relay-host-discovery-v1.json"
const relayWindowsCapacityDiscoveryLimit = 512

type relayWindowsCapacityDiscovery struct {
	file      windows.Handle
	path      string
	identity  windows.ByHandleFileInformation
	pipeName  string
	runtimeID string
	serverPID uint32
	body      []byte
	owner     *windows.SID
	service   *windows.SID
}

func (discovery *relayWindowsCapacityDiscovery) close() {
	if discovery != nil && discovery.file != 0 {
		_ = windows.CloseHandle(discovery.file)
		discovery.file = 0
	}
}

func relayWindowsCapacityDiscoveryPath(root string) string {
	return filepath.Join(root, "var", "lib", "pawtalk-manager", relayWindowsCapacityDiscoveryFile)
}

func relayWindowsCapacityServiceSID(root string) (*windows.SID, error) {
	hash := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(root))))
	name := `NT SERVICE\PawTalkServer-` + hex.EncodeToString(hash[:4])
	service, _, _, err := windows.LookupSID("", name)
	if err != nil || service == nil || !service.IsValid() {
		return nil, errRelayWindowsCapacityWire
	}
	return service, nil
}

func relayWindowsCapacityCurrentService(service *windows.SID) bool {
	local, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil || service == nil {
		return false
	}
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil || !user.User.Sid.Equals(local) {
		return false
	}
	groups, err := token.GetTokenGroups()
	if err != nil {
		return false
	}
	for _, group := range groups.AllGroups() {
		if group.Sid.Equals(service) &&
			group.Attributes&(windows.SE_GROUP_ENABLED|windows.SE_GROUP_USE_FOR_DENY_ONLY) == windows.SE_GROUP_ENABLED {
			return true
		}
	}
	return false
}

func openRelayWindowsCapacityDiscovery(root string) (*relayWindowsCapacityDiscovery, error) {
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil || !filepath.IsAbs(root) || !strings.EqualFold(filepath.Dir(filepath.Clean(root)), programData) {
		return nil, errRelayWindowsCapacityRoot
	}
	service, err := relayWindowsCapacityServiceSID(root)
	if err != nil || !relayWindowsCapacityCurrentService(service) {
		return nil, errRelayWindowsCapacityService
	}
	owner, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, errRelayWindowsCapacityWire
	}
	discovery, err := openRelayWindowsCapacityDiscoveryForIdentity(relayWindowsCapacityDiscoveryPath(root), owner,
		service, uint32(os.Getpid()))
	if err != nil {
		return nil, errRelayWindowsCapacityDiscovery
	}
	return discovery, nil
}

// Test-injected identities allow native unprivileged fixtures. The production
// entry above always requires the current LocalService token and its exact SID.
func openRelayWindowsCapacityDiscoveryForIdentity(path string, owner, service *windows.SID,
	expectedPID uint32) (*relayWindowsCapacityDiscovery, error) {
	if !filepath.IsAbs(path) || owner == nil || service == nil || expectedPID <= 1 {
		return nil, errRelayWindowsCapacityWire
	}
	canonical, err := relayWindowsCapacityCanonicalPath(path)
	if err != nil {
		return nil, errRelayWindowsCapacityWire
	}
	handle, err := windows.CreateFile(windows.StringToUTF16Ptr(canonical), windows.GENERIC_READ|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, errRelayWindowsCapacityWire
	}
	result := &relayWindowsCapacityDiscovery{file: handle, path: canonical, owner: owner, service: service}
	qualified := false
	defer func() {
		if !qualified {
			result.close()
		}
	}()
	if !relayWindowsCapacityDiscoveryFileValid(handle, canonical, owner, service, &result.identity) {
		return nil, errRelayWindowsCapacityWire
	}
	if result.identity.FileSizeHigh != 0 || result.identity.FileSizeLow == 0 ||
		result.identity.FileSizeLow > relayWindowsCapacityDiscoveryLimit {
		return nil, errRelayWindowsCapacityWire
	}
	body := make([]byte, result.identity.FileSizeLow)
	var read uint32
	if err := windows.ReadFile(handle, body, &read, nil); err != nil || read != uint32(len(body)) {
		return nil, errRelayWindowsCapacityWire
	}
	var record struct {
		SchemaVersion     string `json:"schemaVersion"`
		ServerPID         string `json:"serverPID"`
		PipeName          string `json:"pipeName"`
		RuntimeInstanceID string `json:"runtimeInstanceID"`
	}
	if json.Unmarshal(body, &record) != nil || record.SchemaVersion != "1" ||
		record.ServerPID != strconv.FormatUint(uint64(expectedPID), 10) ||
		!strings.HasPrefix(record.PipeName, relayWindowsPipePrefix) ||
		!validHexID(strings.TrimPrefix(record.PipeName, relayWindowsPipePrefix), 32) ||
		!validHexID(record.RuntimeInstanceID, 64) || record.RuntimeInstanceID == relayCapacityZeroDigest {
		return nil, errRelayWindowsCapacityWire
	}
	encoded, err := json.Marshal(record)
	if err != nil || !bytes.Equal(body, encoded) ||
		!relayWindowsCapacityDiscoveryFileValid(handle, canonical, owner, service, nil) {
		return nil, errRelayWindowsCapacityWire
	}
	result.pipeName, result.runtimeID, result.serverPID, result.body =
		record.PipeName, record.RuntimeInstanceID, expectedPID, bytes.Clone(body)
	qualified = true
	return result, nil
}

func relayWindowsCapacityCanonicalPath(path string) (string, error) {
	parent := filepath.Dir(path)
	handle, err := windows.CreateFile(windows.StringToUTF16Ptr(parent), windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return "", errRelayWindowsCapacityWire
	}
	defer windows.CloseHandle(handle)
	var info windows.ByHandleFileInformation
	var resolved [32768]uint16
	n, err := windows.GetFinalPathNameByHandle(handle, &resolved[0], uint32(len(resolved)), 0)
	if err != nil || n < 7 || n >= uint32(len(resolved)) ||
		windows.GetFileInformationByHandle(handle, &info) != nil ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != windows.FILE_ATTRIBUTE_DIRECTORY {
		return "", errRelayWindowsCapacityWire
	}
	canonical, local := strings.CutPrefix(windows.UTF16ToString(resolved[:n]), `\\?\`)
	if !local || len(filepath.VolumeName(canonical)) != 2 {
		return "", errRelayWindowsCapacityWire
	}
	return filepath.Join(canonical, filepath.Base(path)), nil
}

func relayWindowsCapacityDiscoveryFileValid(file windows.Handle, path string, owner, service *windows.SID,
	identity *windows.ByHandleFileInformation) bool {
	var info windows.ByHandleFileInformation
	var fs [16]uint16
	var resolved [32768]uint16
	n, err := windows.GetFinalPathNameByHandle(file, &resolved[0], uint32(len(resolved)), 0)
	kind, kindErr := windows.GetFileType(file)
	if err != nil || n < 7 || n >= uint32(len(resolved)) || kindErr != nil || kind != windows.FILE_TYPE_DISK ||
		!strings.EqualFold(windows.UTF16ToString(resolved[:n]), `\\?\`+path) ||
		windows.GetFileInformationByHandle(file, &info) != nil || info.NumberOfLinks != 1 ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
		windows.GetVolumeInformationByHandle(file, nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))) != nil ||
		windows.UTF16ToString(fs[:]) != "NTFS" || !relayWindowsCapacityTwoACE(file, owner, service,
		windows.STANDARD_RIGHTS_REQUIRED|windows.SYNCHRONIZE|0x1ff, windows.FILE_GENERIC_READ, false) {
		return false
	}
	if identity != nil {
		*identity = info
	}
	return true
}

func relayWindowsCapacityTwoACE(file windows.Handle, owner, service *windows.SID,
	ownerMask, serviceMask uint32, pipe bool) bool {
	kind := windows.SE_OBJECT_TYPE(windows.SE_FILE_OBJECT)
	if pipe {
		kind = windows.SE_KERNEL_OBJECT
	}
	descriptor, err := windows.GetSecurityInfo(file, kind,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	actual, _, ownerErr := descriptor.Owner()
	control, _, controlErr := descriptor.Control()
	acl, _, aclErr := descriptor.DACL()
	if ownerErr != nil || actual == nil || !actual.Equals(owner) || controlErr != nil ||
		control&windows.SE_DACL_PROTECTED == 0 || aclErr != nil || acl == nil || acl.AceCount != 2 {
		return false
	}
	var ownerOK, serviceOK bool
	for index := uint32(0); index < 2; index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, index, &ace) != nil || ace == nil ||
			ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags != 0 {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsValid() || int(ace.Header.AceSize) != int(unsafe.Offsetof(ace.SidStart))+sid.Len() {
			return false
		}
		switch {
		case sid.Equals(owner) && uint32(ace.Mask) == ownerMask:
			ownerOK = true
		case sid.Equals(service) && uint32(ace.Mask) == serviceMask:
			serviceOK = true
		default:
			return false
		}
	}
	return ownerOK && serviceOK
}

func relayWindowsCapacitySameFile(a, b windows.ByHandleFileInformation) bool {
	return a.VolumeSerialNumber == b.VolumeSerialNumber && a.FileIndexHigh == b.FileIndexHigh &&
		a.FileIndexLow == b.FileIndexLow && a.NumberOfLinks == 1 && b.NumberOfLinks == 1
}

func (discovery *relayWindowsCapacityDiscovery) current() bool {
	if discovery == nil || discovery.file == 0 {
		return false
	}
	var pinned windows.ByHandleFileInformation
	if !relayWindowsCapacityDiscoveryFileValid(discovery.file, discovery.path, discovery.owner, discovery.service, &pinned) ||
		!relayWindowsCapacitySameFile(discovery.identity, pinned) {
		return false
	}
	current, err := windows.CreateFile(windows.StringToUTF16Ptr(discovery.path), windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(current)
	var actual windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(current, &actual) != nil ||
		!relayWindowsCapacitySameFile(discovery.identity, actual) || actual.FileSizeHigh != 0 ||
		actual.FileSizeLow != uint32(len(discovery.body)) {
		return false
	}
	data := make([]byte, len(discovery.body))
	var read uint32
	return windows.ReadFile(current, data, &read, nil) == nil && read == uint32(len(data)) &&
		bytes.Equal(data, discovery.body)
}

type relayWindowsCapacityClient struct {
	discovery *relayWindowsCapacityDiscovery
	transport relayWindowsHostTransport
	service   *windows.SID
}

func (client *relayWindowsCapacityClient) close() {
	if client == nil {
		return
	}
	if client.transport.host != 0 {
		_ = windows.CloseHandle(client.transport.host)
		client.transport.host = 0
	}
	client.discovery.close()
}

func openRelayWindowsCapacityClient(root string) (*relayWindowsCapacityClient, error) {
	discovery, err := openRelayWindowsCapacityDiscovery(root)
	if err != nil {
		return nil, err
	}
	manager, err := relayWindowsCapacityCurrentManager(root)
	if err != nil {
		discovery.close()
		return nil, err
	}
	defer windows.CloseHandle(manager)
	owner, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	service, _ := relayWindowsCapacityServiceSID(root)
	client, err := openRelayWindowsCapacityClientForProcess(discovery, manager, owner, service)
	if err != nil {
		discovery.close()
		return nil, errRelayWindowsCapacityPipe
	}
	return client, nil
}

func relayWindowsCapacityCurrentManager(root string) (windows.Handle, error) {
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return 0, relayWindowsCapacityStage("CAPACITY_MANAGER_PROGRAMDATA_UNVERIFIED")
	}
	managerImage := filepath.Join(programData, "PawTalk Server Manager", "pawtalkctl.exe")
	// mgr.Connect and Mgr.OpenService request ALL_ACCESS. The ordinary Server
	// runs as LocalService and only needs the exact service's config and PID.
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, relayWindowsCapacityStage("CAPACITY_MANAGER_SCM_UNVERIFIED")
	}
	defer windows.CloseServiceHandle(manager)
	hash := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(root))))
	name := "PawTalkManager-" + hex.EncodeToString(hash[:4])
	service, err := windows.OpenService(manager, windows.StringToUTF16Ptr(name),
		windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0, relayWindowsCapacityStage("CAPACITY_MANAGER_SERVICE_UNVERIFIED")
	}
	registered := &mgr.Service{Name: name, Handle: service}
	defer registered.Close()
	config, err := registered.Config()
	if err != nil {
		return 0, relayWindowsCapacityStage("CAPACITY_MANAGER_CONFIG_UNVERIFIED")
	}
	args, err := windows.DecomposeCommandLine(config.BinaryPathName)
	if err != nil || len(args) != 4 || !strings.EqualFold(filepath.Clean(args[0]), managerImage) ||
		args[1] != "--service" || args[2] != "manager" || !strings.EqualFold(filepath.Clean(args[3]), filepath.Clean(root)) ||
		config.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS {
		return 0, relayWindowsCapacityStage("CAPACITY_MANAGER_REGISTRATION_UNVERIFIED")
	}
	status, err := registered.Query()
	if err != nil || status.State != svc.Running || status.ProcessId <= 1 {
		return 0, relayWindowsCapacityStage("CAPACITY_MANAGER_RUNNING_UNVERIFIED")
	}
	// The Server only inspects the installed Manager. Waiting on its process
	// requires SYNCHRONIZE, which the ordinary LocalService need not possess.
	// Image, token and exit status all use the limited query right.
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, status.ProcessId)
	if err != nil {
		return 0, relayWindowsCapacityStage("CAPACITY_MANAGER_PROCESS_UNVERIFIED")
	}
	var path [32768]uint16
	n := uint32(len(path))
	if windows.QueryFullProcessImageName(process, 0, &path[0], &n) != nil || n == 0 || n >= uint32(len(path)) ||
		!strings.EqualFold(windows.UTF16ToString(path[:n]), managerImage) {
		windows.CloseHandle(process)
		return 0, relayWindowsCapacityStage("CAPACITY_MANAGER_IMAGE_UNVERIFIED")
	}
	user := windows.Token(0)
	if windows.OpenProcessToken(process, windows.TOKEN_QUERY, &user) != nil {
		windows.CloseHandle(process)
		return 0, relayWindowsCapacityStage("CAPACITY_MANAGER_TOKEN_UNVERIFIED")
	}
	identity, identityErr := user.GetTokenUser()
	user.Close()
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	latest, latestErr := registered.Query()
	if identityErr != nil || system == nil || !identity.User.Sid.Equals(system) || latestErr != nil ||
		latest.State != svc.Running || latest.ProcessId != status.ProcessId || !relayWindowsCapacityProcessAlive(process) {
		windows.CloseHandle(process)
		return 0, relayWindowsCapacityStage("CAPACITY_MANAGER_LIVE_UNVERIFIED")
	}
	return process, nil
}

func relayWindowsCapacityProcessAlive(process windows.Handle) bool {
	var status uint32
	return windows.GetExitCodeProcess(process, &status) == nil && status == 259 // STILL_ACTIVE
}

func openRelayWindowsCapacityClientForProcess(discovery *relayWindowsCapacityDiscovery,
	manager windows.Handle, owner, service *windows.SID) (*relayWindowsCapacityClient, error) {
	if discovery == nil || owner == nil || service == nil || !owner.Equals(discovery.owner) ||
		!service.Equals(discovery.service) || !discovery.current() || !relayWindowsCapacityProcessAlive(manager) {
		return nil, errRelayWindowsCapacityWire
	}
	var token windows.Token
	if windows.OpenProcessToken(manager, windows.TOKEN_QUERY, &token) != nil {
		return nil, errRelayWindowsCapacityWire
	}
	user, err := token.GetTokenUser()
	token.Close()
	if err != nil || !user.User.Sid.Equals(owner) {
		return nil, errRelayWindowsCapacityWire
	}
	transport, err := relayWindowsTransportForProcess(discovery.pipeName, manager, owner)
	if err != nil {
		return nil, errRelayWindowsCapacityWire
	}
	return &relayWindowsCapacityClient{discovery: discovery, transport: transport, service: service}, nil
}

func (client *relayWindowsCapacityClient) pipeMatches(pipe windows.Handle) bool {
	return client != nil && client.discovery.current() && client.transport.matchesPeer(pipe) &&
		relayWindowsCapacityTwoACE(pipe, client.transport.owner, client.service,
			windows.STANDARD_RIGHTS_REQUIRED|windows.SYNCHRONIZE|0x1ff, 0x00120183, true)
}

// exchangeFrame is a bounded transport operation only. Its raw payload is not
// a C command proof. The Host handler must authenticate/order C before dispatch.
func (client *relayWindowsCapacityClient) exchangeFrame(ctx context.Context, body []byte) ([]byte, error) {
	if client == nil || ctx == nil || ctx.Err() != nil || !client.discovery.current() ||
		!client.transport.alive() || len(body) == 0 || len(body) > relayWindowsFrameLimit {
		return nil, errRelayWindowsCapacityWire
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	pipe, err := client.transport.connect(call)
	if err != nil {
		return nil, errRelayWindowsCapacityWire
	}
	stream := os.NewFile(uintptr(pipe), client.transport.name)
	defer stream.Close()
	mode := uint32(windows.PIPE_READMODE_MESSAGE)
	if !client.pipeMatches(pipe) || windows.SetNamedPipeHandleState(pipe, &mode, nil, nil) != nil {
		return nil, errRelayWindowsCapacityWire
	}
	deadline, _ := call.Deadline()
	if stream.SetDeadline(deadline) != nil || call.Err() != nil {
		return nil, errRelayWindowsCapacityWire
	}
	stop := context.AfterFunc(call, func() { _ = stream.SetDeadline(time.Now()) })
	defer stop()
	frame := binary.BigEndian.AppendUint32(make([]byte, 0, len(body)+4), uint32(len(body)))
	frame = append(frame, body...)
	if n, err := stream.Write(frame); err != nil || n != len(frame) {
		return nil, errRelayWindowsCapacityWire
	}
	var reply [relayWindowsFrameLimit + 5]byte
	n, err := stream.Read(reply[:])
	if err != nil || n <= 4 || n > relayWindowsFrameLimit+4 || binary.BigEndian.Uint32(reply[:4]) != uint32(n-4) ||
		call.Err() != nil || !client.pipeMatches(pipe) {
		return nil, errRelayWindowsCapacityWire
	}
	return bytes.Clone(reply[4:n]), nil
}
