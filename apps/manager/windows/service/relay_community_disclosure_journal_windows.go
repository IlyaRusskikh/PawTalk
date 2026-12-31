//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

var errWindowsCommunityDisclosureJournal = errors.New("Windows Community disclosure Host journal needs verified recovery")

const windowsCommunityDisclosureJournalRoot = "pawtalk-community-disclosure-host"
const windowsCommunityDisclosureJournalFile = "authority.journal"
const windowsCommunityDisclosureJournalLimit = 64 << 20

type windowsCommunityDisclosurePending struct {
	NextSequence int64  `json:"nextSequence"`
	OperationID  string `json:"operationId"`
}

type windowsCommunityDisclosureRecord struct {
	Schema         int                                `json:"schema"`
	Index          uint64                             `json:"index"`
	Scope          windowsCommunityDisclosureScope    `json:"scope"`
	Phase          string                             `json:"phase"`
	Committed      *windowsCommunityDisclosureHead    `json:"committed"`
	Pending        *windowsCommunityDisclosurePending `json:"pending"`
	RuntimeID      string                             `json:"runtimeId"`
	OperationID    string                             `json:"operationId"`
	PreviousDigest string                             `json:"previousDigest"`
	Digest         string                             `json:"digest"`
}

func (record windowsCommunityDisclosureRecord) digest() string {
	record.Digest = ""
	raw, _ := json.Marshal(record)
	hash := sha256.Sum256(append([]byte("pawtalk/community-disclosure/windows-host-record/v1\x00"), raw...))
	return hex.EncodeToString(hash[:])
}

func windowsCommunityDisclosureSameHead(first, second *windowsCommunityDisclosureHead) bool {
	return first != nil && second != nil && *first == *second
}

func windowsCommunityDisclosureRecordTransition(prior, next windowsCommunityDisclosureRecord) bool {
	if prior.Schema != 1 || next.Schema != 1 || next.Index != prior.Index+1 || next.Scope != prior.Scope ||
		next.PreviousDigest != prior.Digest || next.Digest != next.digest() || next.OperationID != "" {
		return false
	}
	switch prior.Phase {
	case "armed":
		return next.Phase == "clean" && next.Committed != nil && next.Committed.Sequence == 1 &&
			next.Committed.OperationID == prior.OperationID && next.Pending == nil &&
			windowsRelayLaunchHex(next.RuntimeID, 32)
	case "clean":
		if prior.Committed == nil || next.Committed == nil {
			return false
		}
		if prior.RuntimeID == "" {
			return next.Phase == "clean" && next.Pending == nil &&
				windowsCommunityDisclosureSameHead(prior.Committed, next.Committed) &&
				windowsRelayLaunchHex(next.RuntimeID, 32)
		}
		if next.Phase == "clean" {
			return next.Pending == nil && next.RuntimeID == "" &&
				windowsCommunityDisclosureSameHead(prior.Committed, next.Committed)
		}
		return next.Phase == "prepared" && next.RuntimeID == prior.RuntimeID &&
			windowsCommunityDisclosureSameHead(prior.Committed, next.Committed) && next.Pending != nil &&
			next.Pending.NextSequence == prior.Committed.Sequence+1 &&
			windowsRelayLaunchHex(next.Pending.OperationID, 64) &&
			next.Pending.OperationID != prior.Committed.OperationID
	case "prepared":
		return next.Phase == "clean" && next.RuntimeID == prior.RuntimeID && next.Pending == nil &&
			prior.Pending != nil && next.Committed != nil &&
			next.Committed.Sequence == prior.Pending.NextSequence &&
			next.Committed.OperationID == prior.Pending.OperationID
	}
	return false
}

func windowsCommunityDisclosureDecodeJournal(raw []byte) (windowsCommunityDisclosureRecord, error) {
	var denied windowsCommunityDisclosureRecord
	if len(raw) == 0 || len(raw) > windowsCommunityDisclosureJournalLimit {
		return denied, errWindowsCommunityDisclosureJournal
	}
	var previous windowsCommunityDisclosureRecord
	for index := uint64(1); len(raw) > 0; index++ {
		if len(raw) < 4 {
			return denied, errWindowsCommunityDisclosureJournal
		}
		size := binary.BigEndian.Uint32(raw[:4])
		raw = raw[4:]
		if size == 0 || size > 4096 || len(raw) < int(size) {
			return denied, errWindowsCommunityDisclosureJournal
		}
		frame := raw[:size]
		raw = raw[size:]
		if rejectDuplicateJSON(frame) != nil {
			return denied, errWindowsCommunityDisclosureJournal
		}
		var current windowsCommunityDisclosureRecord
		if json.Unmarshal(frame, &current) != nil || current.Schema != 1 || current.Index != index ||
			current.Digest != current.digest() {
			return denied, errWindowsCommunityDisclosureJournal
		}
		canonical, err := json.Marshal(current)
		if err != nil || !bytes.Equal(canonical, frame) {
			return denied, errWindowsCommunityDisclosureJournal
		}
		if index == 1 {
			if current.Phase != "armed" || current.Committed != nil || current.Pending != nil ||
				current.RuntimeID != "" || current.PreviousDigest != "" ||
				!windowsRelayLaunchHex(current.OperationID, 64) ||
				!strings.HasPrefix(current.Scope.Project, "pawtalk-") ||
				!windowsRelayLaunchHex(strings.TrimPrefix(current.Scope.Project, "pawtalk-"), 12) ||
				!windowsRelayLaunchHex(current.Scope.ServerID, 32) ||
				!windowsRelayLaunchHex(current.Scope.CutoverDigest, 64) ||
				!windowsRelayLaunchHex(current.Scope.RelayID, 64) ||
				!windowsRelayLaunchHex(current.Scope.GenerationID, 64) {
				return denied, errWindowsCommunityDisclosureJournal
			}
		} else if !windowsCommunityDisclosureRecordTransition(previous, current) {
			return denied, errWindowsCommunityDisclosureJournal
		}
		previous = current
	}
	return previous, nil
}

type windowsCommunityDisclosureJournal struct {
	control, root, path string
	owner               *windows.SID
}

func newWindowsCommunityDisclosureJournal(control string, owner *windows.SID) (*windowsCommunityDisclosureJournal, error) {
	root, ok := windowsRelayCapacityProtectedRoot(control, windowsCommunityDisclosureJournalRoot)
	if !ok || owner == nil || !owner.IsValid() {
		return nil, errWindowsCommunityDisclosureJournal
	}
	return &windowsCommunityDisclosureJournal{control: control, root: root,
		path: filepath.Join(root, windowsCommunityDisclosureJournalFile), owner: owner}, nil
}

func (journal *windowsCommunityDisclosureJournal) read() (windowsCommunityDisclosureRecord, error) {
	var denied windowsCommunityDisclosureRecord
	if journal == nil {
		return denied, errWindowsCommunityDisclosureJournal
	}
	root, err := windowsRelayCapacityOpenProtected(journal.root, journal.owner, true, false)
	if err != nil {
		return denied, errWindowsCommunityDisclosureJournal
	}
	defer windows.CloseHandle(root)
	raw, err := windowsRelayCapacityReadProtected(journal.path, journal.owner, windowsCommunityDisclosureJournalLimit)
	if err != nil {
		return denied, errWindowsCommunityDisclosureJournal
	}
	return windowsCommunityDisclosureDecodeJournal(raw)
}

// Every append runs under the existing Host operation lease. A partial write,
// failed fsync, missing file, or malformed predecessor quarantines this lane.
func (journal *windowsCommunityDisclosureJournal) append(lease *windowsRelayHostOperationLease,
	previous windowsCommunityDisclosureRecord, next windowsCommunityDisclosureRecord) error {
	if journal == nil || lease == nil || lease.file == 0 || lease.control != journal.control ||
		!windowsCommunityDisclosureRecordTransition(previous, next) {
		return errWindowsCommunityDisclosureJournal
	}
	observed, err := journal.read()
	if err != nil || observed.Index != previous.Index || observed.Digest != previous.Digest {
		return errWindowsCommunityDisclosureJournal
	}
	raw, err := json.Marshal(next)
	if err != nil || len(raw) > 4096 {
		return errWindowsCommunityDisclosureJournal
	}
	handle, err := windowsRelayCapacityOpenProtected(journal.path, journal.owner, false, true)
	if err != nil {
		return errWindowsCommunityDisclosureJournal
	}
	file := os.NewFile(uintptr(handle), journal.path)
	if _, err := file.Seek(0, io.SeekEnd); err != nil {
		file.Close()
		return errWindowsCommunityDisclosureJournal
	}
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(raw)))
	frame = append(frame, raw...)
	n, writeErr := file.Write(frame)
	if writeErr == nil && n == len(frame) {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil || n != len(frame) ||
		windowsRelayCapacityFlushRoot(journal.root, journal.owner) != nil {
		return errWindowsCommunityDisclosureJournal
	}
	return nil
}

// The protected root is the irreversible first-activation marker. A crash
// before the armed frame cannot be treated as a fresh empty installation.
func (journal *windowsCommunityDisclosureJournal) arm(lease *windowsRelayHostOperationLease,
	scope windowsCommunityDisclosureScope, operationID string) error {
	if journal == nil || lease == nil || lease.file == 0 || lease.control != journal.control ||
		!windowsRelayLaunchHex(operationID, 64) ||
		!strings.HasPrefix(scope.Project, "pawtalk-") ||
		!windowsRelayLaunchHex(strings.TrimPrefix(scope.Project, "pawtalk-"), 12) ||
		!windowsRelayLaunchHex(scope.ServerID, 32) || !windowsRelayLaunchHex(scope.CutoverDigest, 64) ||
		!windowsRelayLaunchHex(scope.RelayID, 64) || !windowsRelayLaunchHex(scope.GenerationID, 64) {
		return errWindowsCommunityDisclosureJournal
	}
	if _, err := os.Lstat(journal.root); !errors.Is(err, os.ErrNotExist) {
		return errWindowsCommunityDisclosureJournal
	}
	if windowsRelayCapacityCreateRoot(journal.root, journal.owner) != nil ||
		windowsRelayCapacityFlushControl(lease) != nil ||
		windowsRelayCapacityCreateProtected(journal.path, journal.owner, nil) != nil {
		return errWindowsCommunityDisclosureJournal
	}
	initial := windowsCommunityDisclosureRecord{Schema: 1, Index: 1, Scope: scope,
		Phase: "armed", OperationID: operationID}
	initial.Digest = initial.digest()
	raw, _ := json.Marshal(initial)
	handle, err := windowsRelayCapacityOpenProtected(journal.path, journal.owner, false, true)
	if err != nil {
		return errWindowsCommunityDisclosureJournal
	}
	file := os.NewFile(uintptr(handle), journal.path)
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(raw)))
	frame = append(frame, raw...)
	n, writeErr := file.Write(frame)
	if writeErr == nil && n == len(frame) {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil || n != len(frame) ||
		windowsRelayCapacityFlushRoot(journal.root, journal.owner) != nil {
		return errWindowsCommunityDisclosureJournal
	}
	return nil
}

func (journal *windowsCommunityDisclosureJournal) transition(ctx context.Context,
	lease *windowsRelayHostOperationLease, request windowsCommunityDisclosureHostRequest,
	verify func(context.Context, windowsCommunityDisclosureScope, windowsCommunityDisclosureHead) error,
	verifyLegacy ...func(context.Context, windowsCommunityDisclosureScope, windowsCommunityDisclosureHead) error) error {
	if ctx.Err() != nil || journal == nil || verify == nil || request.Action == "observe" {
		return errWindowsCommunityDisclosureJournal
	}
	prior, err := journal.read()
	if err != nil || prior.Scope != request.Scope {
		return errWindowsCommunityDisclosureJournal
	}
	next := prior
	next.Index++
	next.PreviousDigest = prior.Digest
	next.OperationID = ""
	switch request.Action {
	case "activate":
		if prior.Phase == "clean" && prior.RuntimeID == request.RuntimeID &&
			windowsCommunityDisclosureSameHead(prior.Committed, request.Head) &&
			verify(ctx, request.Scope, *request.Head) == nil {
			// The durable activation may have succeeded while its reply was
			// lost. This exact live runtime can complete its local guard setup.
			return nil
		}
		if prior.Phase != "armed" || prior.OperationID != request.Head.OperationID ||
			verify(ctx, request.Scope, *request.Head) != nil {
			return errWindowsCommunityDisclosureJournal
		}
		next.Phase, next.Committed, next.RuntimeID = "clean", request.Head, request.RuntimeID
	case "beginRuntime":
		if prior.Phase != "clean" || (prior.RuntimeID != "" && prior.RuntimeID != request.RuntimeID) ||
			!windowsCommunityDisclosureSameHead(prior.Committed, request.Head) ||
			verify(ctx, request.Scope, *request.Head) != nil {
			return errWindowsCommunityDisclosureJournal
		}
		// A reply can be lost after the durable append. The same pinned live
		// process may repeat this exact begin only after the Host rechecks the
		// committed projection. No second journal frame is needed. A different
		// runtime must still be quarantined until the old one closes.
		if prior.RuntimeID == request.RuntimeID {
			return nil
		}
		next.RuntimeID = request.RuntimeID
	case "beginMigration":
		if len(verifyLegacy) != 1 || verifyLegacy[0] == nil || prior.Phase != "clean" ||
			prior.RuntimeID != "" || !windowsCommunityDisclosureSameHead(prior.Committed, request.Head) {
			return errWindowsCommunityDisclosureJournal
		}
		intent, readErr := windowsCommunityDisclosureReadMigration(journal)
		if readErr != nil || intent.Scope != prior.Scope || intent.ExpectedHead != *prior.Committed ||
			intent.OperationID != request.OperationID || verifyLegacy[0](ctx, request.Scope, *request.Head) != nil {
			return errWindowsCommunityDisclosureJournal
		}
		next.RuntimeID = request.RuntimeID
	case "prepare":
		if prior.Phase != "clean" || prior.RuntimeID != request.RuntimeID ||
			!windowsCommunityDisclosureSameHead(prior.Committed, request.Predecessor) {
			return errWindowsCommunityDisclosureJournal
		}
		migrationPath := filepath.Join(journal.root, windowsCommunityDisclosureMigrationFile)
		if _, statErr := os.Lstat(migrationPath); statErr == nil {
			intent, readErr := windowsCommunityDisclosureReadMigration(journal)
			if readErr != nil || intent.Scope != prior.Scope ||
				(intent.ExpectedHead == *prior.Committed && intent.OperationID != request.OperationID) {
				return errWindowsCommunityDisclosureJournal
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return errWindowsCommunityDisclosureJournal
		}
		next.Phase = "prepared"
		next.Pending = &windowsCommunityDisclosurePending{*request.NextSequence, request.OperationID}
	case "finalize":
		if prior.Phase != "prepared" || prior.RuntimeID != request.RuntimeID ||
			!windowsCommunityDisclosureSameHead(prior.Committed, request.Predecessor) ||
			prior.Pending == nil || prior.Pending.NextSequence != request.Successor.Sequence ||
			prior.Pending.OperationID != request.Successor.OperationID ||
			verify(ctx, request.Scope, *request.Successor) != nil {
			return errWindowsCommunityDisclosureJournal
		}
		next.Phase, next.Committed, next.Pending = "clean", request.Successor, nil
	case "endRuntime":
		if prior.Phase != "clean" || prior.RuntimeID != request.RuntimeID ||
			!windowsCommunityDisclosureSameHead(prior.Committed, request.Committed) ||
			verify(ctx, request.Scope, *request.Committed) != nil {
			return errWindowsCommunityDisclosureJournal
		}
		next.RuntimeID = ""
	default:
		return errWindowsCommunityDisclosureJournal
	}
	next.Digest = next.digest()
	if journal.append(lease, prior, next) != nil {
		return errWindowsCommunityDisclosureJournal
	}
	return nil
}
