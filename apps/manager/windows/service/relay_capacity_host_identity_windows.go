//go:build windows

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// These isolated records never authorize Relay OPEN. An installed caller must
// first qualify the installation, hold operation.lock, and stop legacy writers.
var errWindowsRelayCapacityHostIdentity = errors.New("Windows Relay capacity Host identity is unavailable")

const windowsRelayCapacityIdentityRoot = "pawtalk-host-identity"
const windowsRelayCapacitySchemaRoot = "pawtalk-relay-capacity-schema"
const windowsRelayCapacityIdentityFile = "relay-capacity-identity.json"
const windowsRelayCapacityFirstIntentFile = "relay-capacity-first-intent.v1.json"

type windowsRelayCapacityFirstIntent struct {
	SchemaVersion        string `json:"schemaVersion"`
	Project              string `json:"project"`
	RelayID              string `json:"relayID"`
	Generation           string `json:"relayGeneration"`
	RuntimeID            string `json:"runtimeInstanceID"`
	FRevision            string `json:"fRevision"`
	FOperation           string `json:"fOperation"`
	FDigest              string `json:"fDigest"`
	OperationID          string `json:"operationID"`
	PreviousIntentDigest string `json:"previousIntentDigest"`
	RecordDigest         string `json:"recordDigest"`
}

type windowsRelayCapacityIdentityRecord struct {
	SchemaVersion   string `json:"schemaVersion"`
	Project         string `json:"project"`
	HostAuthorityID string `json:"hostAuthorityID"`
	AuthorityEpoch  string `json:"authorityEpoch"`
	IntentDigest    string `json:"intentDigest"`
	RecordDigest    string `json:"recordDigest"`
}

type windowsRelayCapacityHostIdentity struct {
	control string
	root    string
	record  windowsRelayCapacityIdentityRecord
}

func windowsRelayCapacityProtectedRoot(control, name string) (string, bool) {
	clean, local := windowsRelayLocalLaunchPath(control)
	if !local || !strings.EqualFold(filepath.Base(clean), "pawtalk-manager") {
		return "", false
	}
	return filepath.Join(filepath.Dir(clean), name), true
}

func windowsRelayCapacityOwnerSecurity(owner *windows.SID, directory bool) (*windows.SecurityAttributes, error) {
	if owner == nil || !owner.IsValid() {
		return nil, errWindowsRelayCapacityHostIdentity
	}
	flags := ""
	if directory {
		flags = "OICI"
	}
	descriptor, err := windows.SecurityDescriptorFromString("O:" + owner.String() +
		"D:P(A;" + flags + ";GA;;;" + owner.String() + ")")
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}, nil
}

func windowsRelayCapacityOpenProtected(path string, owner *windows.SID, directory, write bool) (windows.Handle, error) {
	access := uint32(windows.GENERIC_READ | windows.READ_CONTROL)
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if write {
		access |= windows.GENERIC_WRITE
		flags |= windows.FILE_FLAG_WRITE_THROUGH
	}
	if directory {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	handle, err := windows.CreateFile(wide(path), access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return 0, err
	}
	if _, exact := windowsRelayFinalLaunchPath(handle, path, directory); !exact ||
		!windowsRelayFloorKeySecurity(handle, owner, directory) {
		windows.CloseHandle(handle)
		return 0, errWindowsRelayCapacityHostIdentity
	}
	if _, err := windowsRelayRetirementObject(handle, directory); err != nil {
		windows.CloseHandle(handle)
		return 0, err
	}
	return handle, nil
}

func windowsRelayCapacityReadProtected(path string, owner *windows.SID, limit int64) ([]byte, error) {
	handle, err := windowsRelayCapacityOpenProtected(path, owner, false, false)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(handle), path)
	raw, readErr := io.ReadAll(io.LimitReader(file, limit+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || int64(len(raw)) > limit {
		return nil, errors.Join(errWindowsRelayCapacityHostIdentity, readErr, closeErr)
	}
	return raw, nil
}

func windowsRelayCapacityCreateProtected(path string, owner *windows.SID, raw []byte) error {
	attributes, err := windowsRelayCapacityOwnerSecurity(owner, false)
	if err != nil {
		return err
	}
	handle, err := windows.CreateFile(wide(path), windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL,
		0, attributes, windows.CREATE_NEW, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_WRITE_THROUGH, 0)
	if err != nil {
		return err
	}
	if _, exact := windowsRelayFinalLaunchPath(handle, path, false); !exact ||
		!windowsRelayFloorKeySecurity(handle, owner, false) {
		windows.CloseHandle(handle)
		return errWindowsRelayCapacityHostIdentity
	}
	if _, err := windowsRelayRetirementObject(handle, false); err != nil {
		windows.CloseHandle(handle)
		return errors.Join(errWindowsRelayCapacityHostIdentity, err)
	}
	file := os.NewFile(uintptr(handle), path)
	n, writeErr := file.Write(raw)
	if writeErr == nil && n == len(raw) {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil || n != len(raw) {
		return errors.Join(errWindowsRelayCapacityHostIdentity, writeErr, closeErr)
	}
	return nil
}

func windowsRelayCapacityCreateRoot(path string, owner *windows.SID) error {
	attributes, err := windowsRelayCapacityOwnerSecurity(owner, true)
	if err != nil {
		return err
	}
	if err := windows.CreateDirectory(wide(path), attributes); err != nil {
		return err
	}
	// Retain the directory after every later failure. It is evidence that
	// first activation was attempted, even if no record reached the disk.
	handle, err := windowsRelayCapacityOpenProtected(path, owner, true, true)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)
	return windows.FlushFileBuffers(handle)
}

func windowsRelayCapacityFlushRoot(path string, owner *windows.SID) error {
	handle, err := windowsRelayCapacityOpenProtected(path, owner, true, true)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)
	return windows.FlushFileBuffers(handle)
}

func windowsRelayCapacityFlushControl(lease *windowsRelayHostOperationLease) error {
	if lease == nil || lease.file == 0 || lease.control == "" {
		return errWindowsRelayCapacityHostIdentity
	}
	handle, err := windows.CreateFile(wide(lease.control), windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_WRITE_THROUGH, 0)
	if err != nil {
		return errors.Join(errWindowsRelayCapacityHostIdentity, err)
	}
	defer windows.CloseHandle(handle)
	if _, exact := windowsRelayFinalLaunchPath(handle, lease.control, true); !exact {
		return errWindowsRelayCapacityHostIdentity
	}
	if _, err := windowsRelayRetirementObject(handle, true); err != nil {
		return errors.Join(errWindowsRelayCapacityHostIdentity, err)
	}
	return windows.FlushFileBuffers(handle)
}

func windowsRelayCapacityIdentityDigest(record windowsRelayCapacityIdentityRecord) string {
	record.RecordDigest = ""
	raw, _ := json.Marshal(record)
	hash := sha256.Sum256(append([]byte("pawtalk/relay-capacity/host-identity/v1\x00"), raw...))
	return hex.EncodeToString(hash[:])
}

func windowsRelayCapacityFirstIntentDigest(record windowsRelayCapacityFirstIntent) string {
	record.RecordDigest = ""
	raw, _ := json.Marshal(record)
	hash := sha256.Sum256(append([]byte("pawtalk/relay-capacity/first-intent/v1\x00"), raw...))
	return hex.EncodeToString(hash[:])
}

func windowsRelayCapacityReadFirstIntent(control, project string, owner *windows.SID) (windowsRelayCapacityFirstIntent, error) {
	prior, err := readWindowsRelayCapacityOperatorIntent(control, owner)
	if err != nil {
		return windowsRelayCapacityFirstIntent{}, errWindowsRelayCapacityHostIdentity
	}
	raw, err := windowsRelayCapacityReadProtected(filepath.Join(control, windowsRelayCapacityFirstIntentFile), owner, 1024)
	if err != nil {
		return windowsRelayCapacityFirstIntent{}, errWindowsRelayCapacityHostIdentity
	}
	var record windowsRelayCapacityFirstIntent
	if json.Unmarshal(raw, &record) != nil || record.SchemaVersion != "1" || record.Project != project ||
		!windowsRelayLaunchHex(record.RelayID, 64) || !windowsRelayLaunchHex(record.Generation, 64) ||
		!windowsRelayLaunchHex(record.RuntimeID, 64) || !validWindowsRelayCapacityDecimal(record.FRevision) ||
		!windowsRelayLaunchHex(record.FOperation, 64) || !windowsRelayLaunchHex(record.FDigest, 64) ||
		!windowsRelayLaunchHex(record.OperationID, 64) ||
		record.PreviousIntentDigest != prior.RecordDigest ||
		record.RecordDigest != windowsRelayCapacityFirstIntentDigest(record) {
		return windowsRelayCapacityFirstIntent{}, errWindowsRelayCapacityHostIdentity
	}
	canonical, _ := json.Marshal(record)
	if !bytes.Equal(raw, canonical) {
		return windowsRelayCapacityFirstIntent{}, errWindowsRelayCapacityHostIdentity
	}
	return record, nil
}

func openWindowsRelayCapacityHostIdentity(control, project string, owner *windows.SID) (*windowsRelayCapacityHostIdentity, error) {
	root, valid := windowsRelayCapacityProtectedRoot(control, windowsRelayCapacityIdentityRoot)
	if !valid || owner == nil || !owner.IsValid() || !windowsRelayFloorProject.MatchString(project) ||
		!windowsRelayCapacityNativeCutoverEvidence(control) {
		return nil, errWindowsRelayCapacityHostIdentity
	}
	intent, err := windowsRelayCapacityReadFirstIntent(control, project, owner)
	if err != nil {
		return nil, errWindowsRelayCapacityHostIdentity
	}
	rebound, err := readWindowsRelayCapacityRuntimeRebound(control, owner)
	if err != nil || rebound.Activation != intent {
		return nil, errWindowsRelayCapacityHostIdentity
	}
	handle, err := windowsRelayCapacityOpenProtected(root, owner, true, false)
	if err != nil {
		return nil, errors.Join(errWindowsRelayCapacityHostIdentity, err)
	}
	windows.CloseHandle(handle)
	schemaRoot, ok := windowsRelayCapacityProtectedRoot(control, windowsRelayCapacitySchemaRoot)
	if !ok {
		return nil, errWindowsRelayCapacityHostIdentity
	}
	schemaHandle, err := windowsRelayCapacityOpenProtected(schemaRoot, owner, true, false)
	if err != nil {
		return nil, errors.Join(errWindowsRelayCapacityHostIdentity, err)
	}
	windows.CloseHandle(schemaHandle)
	raw, err := windowsRelayCapacityReadProtected(filepath.Join(root, windowsRelayCapacityIdentityFile), owner, 1024)
	if err != nil {
		return nil, errors.Join(errWindowsRelayCapacityHostIdentity, err)
	}
	var record windowsRelayCapacityIdentityRecord
	if json.Unmarshal(raw, &record) != nil || record.SchemaVersion != "1" || record.Project != project ||
		!windowsRelayLaunchHex(record.HostAuthorityID, 64) || !windowsRelayLaunchHex(record.AuthorityEpoch, 64) ||
		record.IntentDigest != intent.RecordDigest ||
		record.RecordDigest != windowsRelayCapacityIdentityDigest(record) {
		return nil, errWindowsRelayCapacityHostIdentity
	}
	canonical, _ := json.Marshal(record)
	if !bytes.Equal(raw, canonical) {
		return nil, errWindowsRelayCapacityHostIdentity
	}
	return &windowsRelayCapacityHostIdentity{control: control, root: root, record: record}, nil
}

// Explicit first activation only. The caller must hold operation.lock and
// prove exact current F, installed project, and absence of every older
// capacity authority artifact. This API never runs during ordinary startup.
func initializeWindowsRelayCapacityHostIdentity(lease *windowsRelayHostOperationLease,
	permit *windowsRelayCapacityReboundPermit, owner *windows.SID,
	qualifiedFirstActivation func(windowsRelayCapacityFirstIntent) bool) (*windowsRelayCapacityHostIdentity, error) {
	if permit == nil || permit.spent.Swap(true) || lease == nil || lease.file == 0 ||
		permit.control != lease.control || owner == nil || !owner.IsValid() || permit.owner != owner.String() {
		return nil, errWindowsRelayCapacityHostIdentity
	}
	stored, err := readWindowsRelayCapacityRuntimeRebound(lease.control, owner)
	if err != nil || stored != permit.record {
		return nil, errWindowsRelayCapacityHostIdentity
	}
	activation := permit.record.Activation
	first, err := windowsRelayCapacityReadFirstIntent(lease.control, activation.Project, owner)
	if err != nil || first != activation {
		return nil, errWindowsRelayCapacityHostIdentity
	}
	if !windowsRelayFloorProject.MatchString(activation.Project) ||
		!windowsRelayLaunchHex(activation.RelayID, 64) || !windowsRelayLaunchHex(activation.Generation, 64) ||
		!windowsRelayLaunchHex(activation.RuntimeID, 64) || !validWindowsRelayCapacityDecimal(activation.FRevision) ||
		!windowsRelayLaunchHex(activation.FOperation, 64) || !windowsRelayLaunchHex(activation.FDigest, 64) ||
		!windowsRelayLaunchHex(activation.OperationID, 64) ||
		qualifiedFirstActivation == nil || !windowsRelayCapacityRuntimeReboundNativeArtifacts(lease.control) ||
		!qualifiedFirstActivation(activation) {
		return nil, errWindowsRelayCapacityHostIdentity
	}
	root, valid := windowsRelayCapacityProtectedRoot(lease.control, windowsRelayCapacityIdentityRoot)
	schema, schemaValid := windowsRelayCapacityProtectedRoot(lease.control, windowsRelayCapacitySchemaRoot)
	if !valid || !schemaValid {
		return nil, errWindowsRelayCapacityHostIdentity
	}
	for _, path := range []string{root, schema,
		filepath.Join(lease.control, "relay-capacity.key"),
		filepath.Join(lease.control, "relay-capacity-policy.journal"),
		filepath.Join(lease.control, "relay-capacity-head.journal"),
		filepath.Join(lease.control, "relay-capacity-authority-anchor.journal"),
		filepath.Join(filepath.Dir(lease.control), "pawtalk-relay-capacity-witness"),
		filepath.Join(filepath.Dir(lease.control), "pawtalk-relay-capacity-command")} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return nil, errWindowsRelayCapacityHostIdentity
		}
	}
	current, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !current.User.Sid.Equals(owner) {
		return nil, errWindowsRelayCapacityHostIdentity
	}
	// The independent one-use first intent was already flushed by rebound.
	// Neither failure nor partial loss may cause this initializer to recreate it.
	if err := windowsRelayCapacityFlushControl(lease); err != nil {
		return nil, errors.Join(errWindowsRelayCapacityHostIdentity, err)
	}
	if err := windowsRelayCapacityCreateRoot(root, owner); err != nil {
		return nil, errors.Join(errWindowsRelayCapacityHostIdentity, err)
	}
	var id, epoch [32]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(epoch[:]); err != nil {
		return nil, err
	}
	record := windowsRelayCapacityIdentityRecord{SchemaVersion: "1", Project: activation.Project,
		HostAuthorityID: hex.EncodeToString(id[:]), AuthorityEpoch: hex.EncodeToString(epoch[:]),
		IntentDigest: first.RecordDigest}
	record.RecordDigest = windowsRelayCapacityIdentityDigest(record)
	raw, _ := json.Marshal(record)
	if err := windowsRelayCapacityCreateProtected(filepath.Join(root, windowsRelayCapacityIdentityFile), owner, raw); err != nil {
		return nil, errors.Join(errWindowsRelayCapacityHostIdentity, err)
	}
	if err := windowsRelayCapacityFlushRoot(root, owner); err != nil || !qualifiedFirstActivation(activation) {
		return nil, errWindowsRelayCapacityHostIdentity
	}
	if err := windowsRelayCapacityCreateRoot(schema, owner); err != nil {
		return nil, errors.Join(errWindowsRelayCapacityHostIdentity, err)
	}
	var key, virgin [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, err
	}
	if err := windowsRelayCapacityCreateProtected(filepath.Join(schema, windowsRelayCapacitySchemaKey), owner, key[:]); err != nil {
		return nil, errors.Join(errWindowsRelayCapacityHostIdentity, err)
	}
	if _, err := rand.Read(virgin[:]); err != nil {
		return nil, err
	}
	if err := windowsRelayCapacityCreateProtected(filepath.Join(schema, windowsRelayCapacitySchemaVirgin), owner, virgin[:]); err != nil {
		return nil, errors.Join(errWindowsRelayCapacityHostIdentity, err)
	}
	if _, err := rand.Read(virgin[:]); err != nil {
		return nil, err
	}
	if err := windowsRelayCapacityCreateProtected(filepath.Join(schema, windowsRelayCapacityCommandVirgin), owner, virgin[:]); err != nil {
		return nil, errors.Join(errWindowsRelayCapacityHostIdentity, err)
	}
	if err := windowsRelayCapacityFlushRoot(schema, owner); err != nil {
		return nil, errors.Join(errWindowsRelayCapacityHostIdentity, err)
	}
	return openWindowsRelayCapacityHostIdentity(lease.control, activation.Project, owner)
}
