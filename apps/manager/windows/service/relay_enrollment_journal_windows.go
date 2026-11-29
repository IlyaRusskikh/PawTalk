package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	errWindowsRelayEnrollmentJournalAbsent     = errors.New("Windows Relay enrollment journal is absent")
	errWindowsRelayEnrollmentJournalUnfinished = errors.New("Windows Relay enrollment journal is unfinished")
	errWindowsRelayEnrollmentJournalGap        = errors.New("Windows Relay enrollment journal has a missing phase")
	errWindowsRelayEnrollmentJournalCorrupt    = errors.New("Windows Relay enrollment journal record is invalid")
	errWindowsRelayEnrollmentJournalIdentity   = errors.New("Windows Relay enrollment journal identity differs")
	errWindowsRelayEnrollmentJournalTransition = errors.New("Windows Relay enrollment journal phase cannot advance")
)

type windowsRelayEnrollmentPhase string

const (
	windowsRelayEnrollmentPrepared           windowsRelayEnrollmentPhase = "PREPARED"
	windowsRelayEnrollmentMarkerPublished    windowsRelayEnrollmentPhase = "MARKER_PUBLISHED"
	windowsRelayEnrollmentWrapperStopped     windowsRelayEnrollmentPhase = "WRAPPER_STOPPED"
	windowsRelayEnrollmentFenceCreated       windowsRelayEnrollmentPhase = "FENCE_CREATED"
	windowsRelayEnrollmentEnrolled           windowsRelayEnrollmentPhase = "ENROLLED"
	windowsRelayEnrollmentJournalRecordLimit                             = 1024
)

var windowsRelayEnrollmentPhases = [...]windowsRelayEnrollmentPhase{
	windowsRelayEnrollmentPrepared, windowsRelayEnrollmentMarkerPublished, windowsRelayEnrollmentWrapperStopped,
	windowsRelayEnrollmentFenceCreated, windowsRelayEnrollmentEnrolled,
}
var windowsRelayEnrollmentPhaseFiles = [...]string{
	"01-prepared.json", "02-marker-published.json", "03-wrapper-stopped.json", "04-fence-created.json", "05-enrolled.json",
}

type windowsRelayEnrollmentJournalIdentity struct {
	OperationID     string `json:"operationId"`
	Project         string `json:"project"`
	RelayID         string `json:"relayId"`
	Generation      string `json:"generation"`
	AuthorityDigest string `json:"authorityDigest"`
	WrapperPID      uint32 `json:"wrapperPid"`
	// Exact creation FILETIME in 100-ns ticks, read from the authenticated
	// pinned wrapper process rather than recovered by reopening its numeric PID.
	WrapperCreated uint64 `json:"wrapperCreated"`
}

func (identity windowsRelayEnrollmentJournalIdentity) valid() bool {
	return windowsRelayLaunchHex(identity.OperationID, 32) && strings.HasPrefix(identity.Project, "pawtalk-") &&
		windowsRelayLaunchHex(strings.TrimPrefix(identity.Project, "pawtalk-"), 12) &&
		windowsRelayLaunchHex(identity.RelayID, 64) && windowsRelayLaunchHex(identity.Generation, 64) &&
		windowsRelayLaunchHex(identity.AuthorityDigest, 64) && identity.WrapperPID != 0 && identity.WrapperCreated != 0
}

type windowsRelayEnrollmentJournalRecord struct {
	Schema uint8 `json:"schema"`
	windowsRelayEnrollmentJournalIdentity
	Phase windowsRelayEnrollmentPhase `json:"phase"`
}

type windowsRelayEnrollmentJournal struct {
	path    string
	owner   *windows.SID
	handle  windows.Handle
	parents windowsRelayLaunchDirectories
}

func pinWindowsRelayEnrollmentJournal(root string, create bool) (*windowsRelayEnrollmentJournal, error) {
	system, err := localWindowsRelaySystem()
	if err != nil {
		return nil, err
	}
	return pinWindowsRelayEnrollmentJournalForOwner(root, create, system)
}

// Authorization belongs to the LocalSystem caller and its installation
// interlock. This lower-level pin also accepts the current test account's SID
// for exercising real NTFS operations without modifying any installed services.
func pinWindowsRelayEnrollmentJournalForOwner(root string, create bool, owner *windows.SID) (*windowsRelayEnrollmentJournal, error) {
	root, local := windowsRelayLocalLaunchPath(root)
	if !local || owner == nil {
		return nil, errWindowsRelayEnrollmentJournalCorrupt
	}
	parent := filepath.Dir(windowsRelayEnrollmentPath(root))
	parents, err := pinWindowsRelayLaunchDirectories(parent)
	if err != nil {
		return nil, errors.Join(errWindowsRelayEnrollmentJournalCorrupt, err)
	}
	journal := &windowsRelayEnrollmentJournal{path: filepath.Join(parent, "relay-windows-enrollment-journal"), owner: owner, parents: parents}
	pinned := false
	defer func() {
		if !pinned {
			journal.close()
		}
	}()
	name, err := windows.UTF16PtrFromString(journal.path)
	if err != nil {
		return nil, errors.Join(errWindowsRelayEnrollmentJournalCorrupt, err)
	}
	if create {
		security, err := windowsRelayEnrollmentJournalSecurity(owner)
		if err != nil {
			return nil, err
		}
		if err := windows.CreateDirectory(name, &security); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return nil, errors.Join(errWindowsRelayEnrollmentJournalCorrupt, err)
		}
	}
	journal.handle, err = windows.CreateFile(name, windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL,
		windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil, errWindowsRelayEnrollmentJournalAbsent
	}
	if err != nil {
		return nil, errors.Join(errWindowsRelayEnrollmentJournalCorrupt, err)
	}
	if !verifyWindowsRelayEnrollmentJournalObject(journal.handle, journal.path, owner, true) {
		return nil, errWindowsRelayEnrollmentJournalCorrupt
	}
	pinned = true
	return journal, nil
}

func (journal *windowsRelayEnrollmentJournal) close() {
	if journal.handle != 0 && journal.handle != windows.InvalidHandle {
		_ = windows.CloseHandle(journal.handle)
	}
	journal.handle = 0
	journal.parents.close()
}

func windowsRelayEnrollmentJournalSecurity(owner *windows.SID) (windows.SecurityAttributes, error) {
	descriptor, err := windows.SecurityDescriptorFromString("O:" + owner.String() + "D:P(A;;FA;;;" + owner.String() + ")")
	return windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: descriptor,
	}, err
}

func verifyWindowsRelayEnrollmentJournalObject(handle windows.Handle, path string, owner *windows.SID, directory bool) bool {
	kind, typeErr := windows.GetFileType(handle)
	var filesystem [16]uint16
	if _, exact := windowsRelayFinalLaunchPath(handle, path, directory); !exact || typeErr != nil || kind != windows.FILE_TYPE_DISK ||
		windows.GetVolumeInformationByHandle(handle, nil, 0, nil, nil, nil, &filesystem[0], uint32(len(filesystem))) != nil ||
		windows.UTF16ToString(filesystem[:]) != "NTFS" {
		return false
	}
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil || !windowsRelayProcessSecurityMatches(descriptor, owner) {
		return false
	}
	acl, _, err := descriptor.DACL()
	var ace *windows.ACCESS_ALLOWED_ACE
	const fileAllAccess = 0x001f01ff
	return err == nil && windows.GetAce(acl, 0, &ace) == nil && ace.Header.AceFlags == 0 && ace.Mask == fileAllAccess
}

// A complete record describes a previously finished transition. Even ENROLLED
// conveys no launch authorization and must be independently reconciled.
func (journal *windowsRelayEnrollmentJournal) read(expected windowsRelayEnrollmentJournalIdentity) (windowsRelayEnrollmentPhase, error) {
	if journal.handle == 0 || !expected.valid() {
		return "", errWindowsRelayEnrollmentJournalIdentity
	}
	directory, err := os.Open(journal.path)
	if err != nil {
		return "", errors.Join(errWindowsRelayEnrollmentJournalCorrupt, err)
	}
	names, readErr := directory.Readdirnames(len(windowsRelayEnrollmentPhases) + 1)
	closeErr := directory.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(names) > len(windowsRelayEnrollmentPhases) {
		return "", errors.Join(errWindowsRelayEnrollmentJournalCorrupt, readErr, closeErr)
	}
	if len(names) == 0 {
		return "", errWindowsRelayEnrollmentJournalAbsent
	}
	for _, name := range names {
		if !slices.Contains(windowsRelayEnrollmentPhaseFiles[:], name) {
			return "", errWindowsRelayEnrollmentJournalCorrupt
		}
	}
	for index, name := range windowsRelayEnrollmentPhaseFiles[:len(names)] {
		if !slices.Contains(names, name) {
			return "", errWindowsRelayEnrollmentJournalGap
		}
		record, err := journal.readPhase(name, windowsRelayEnrollmentPhases[index])
		if err != nil {
			return "", err
		}
		if record.windowsRelayEnrollmentJournalIdentity != expected {
			return "", errWindowsRelayEnrollmentJournalIdentity
		}
	}
	last := windowsRelayEnrollmentPhases[len(names)-1]
	if last != windowsRelayEnrollmentEnrolled {
		return last, errWindowsRelayEnrollmentJournalUnfinished
	}
	return last, nil
}

func (journal *windowsRelayEnrollmentJournal) readPhase(name string, phase windowsRelayEnrollmentPhase) (windowsRelayEnrollmentJournalRecord, error) {
	var record windowsRelayEnrollmentJournalRecord
	path := filepath.Join(journal.path, name)
	handle, err := windows.CreateFile(wide(path), windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return record, errors.Join(errWindowsRelayEnrollmentJournalCorrupt, err)
	}
	file := os.NewFile(uintptr(handle), path)
	defer file.Close()
	if !verifyWindowsRelayEnrollmentJournalObject(handle, path, journal.owner, false) {
		return record, errWindowsRelayEnrollmentJournalCorrupt
	}
	body, err := io.ReadAll(io.LimitReader(file, windowsRelayEnrollmentJournalRecordLimit+1))
	if err != nil || len(body) > windowsRelayEnrollmentJournalRecordLimit || json.Unmarshal(body, &record) != nil ||
		record.Schema != 1 || record.Phase != phase || !record.windowsRelayEnrollmentJournalIdentity.valid() {
		return record, errors.Join(errWindowsRelayEnrollmentJournalCorrupt, err)
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(body, append(canonical, '\n')) {
		return record, errors.Join(errWindowsRelayEnrollmentJournalCorrupt, err)
	}
	return record, nil
}

// The caller serializes the installed operation and authorizes each
// transition. A partially created phase stays on disk and blocks advancement.
func (journal *windowsRelayEnrollmentJournal) append(expected windowsRelayEnrollmentJournalIdentity,
	next windowsRelayEnrollmentPhase, requireCurrent func() bool) (result error) {
	last, err := journal.read(expected)
	switch {
	case errors.Is(err, errWindowsRelayEnrollmentJournalAbsent):
		if next != windowsRelayEnrollmentPrepared {
			return errWindowsRelayEnrollmentJournalTransition
		}
	case errors.Is(err, errWindowsRelayEnrollmentJournalUnfinished):
		index := slices.Index(windowsRelayEnrollmentPhases[:], last)
		if next != windowsRelayEnrollmentPhases[index+1] {
			return errWindowsRelayEnrollmentJournalTransition
		}
	case err != nil:
		return err
	default:
		return errWindowsRelayEnrollmentJournalTransition
	}
	security, err := windowsRelayEnrollmentJournalSecurity(journal.owner)
	if err != nil {
		return err
	}
	body, err := json.Marshal(windowsRelayEnrollmentJournalRecord{1, expected, next})
	if err != nil {
		return err
	}
	if requireCurrent == nil || !requireCurrent() {
		return errWindowsRelayEnrollmentJournalTransition
	}
	index := slices.Index(windowsRelayEnrollmentPhases[:], next)
	path := filepath.Join(journal.path, windowsRelayEnrollmentPhaseFiles[index])
	handle, err := windows.CreateFile(wide(path), windows.GENERIC_READ|windows.GENERIC_WRITE, 0, &security, windows.CREATE_NEW,
		windows.FILE_FLAG_WRITE_THROUGH|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return errors.Join(errWindowsRelayEnrollmentJournalTransition, err)
	}
	defer func() { result = errors.Join(result, windows.CloseHandle(handle)) }()
	if !verifyWindowsRelayEnrollmentJournalObject(handle, path, journal.owner, false) {
		return errWindowsRelayEnrollmentJournalCorrupt
	}
	body = append(body, '\n')
	var count uint32
	if err := windows.WriteFile(handle, body, &count, nil); err != nil || int(count) != len(body) {
		return errors.Join(errWindowsRelayEnrollmentJournalCorrupt, err)
	}
	if err := windows.FlushFileBuffers(handle); err != nil {
		return errors.Join(errWindowsRelayEnrollmentJournalCorrupt, err)
	}
	if !requireCurrent() {
		return errWindowsRelayEnrollmentJournalTransition
	}
	return nil
}
