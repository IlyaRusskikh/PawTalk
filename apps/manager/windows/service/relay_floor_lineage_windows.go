//go:build windows

package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"pawtalk/manager-host/relayfloor"

	"golang.org/x/sys/windows"
)

// This narrow native prototype has no production caller. The key must be
// provisioned by a separately qualified Host authority, outside Server backup.
// In particular, this code must never generate a replacement key on failure.
const windowsRelayFloorLineageFilename = "relay-floor-lineage.journal"
const windowsRelayFloorLineageMaxBytes = 1 << 20
const windowsRelayFloorLineageLineMaxBytes = 16 << 10
const windowsRelayFloorLineageRawMaxBytes = 4096

var windowsRelayFloorProject = regexp.MustCompile(`^pawtalk-[0-9a-f]{12}$`)
var windowsRelayFloorOperation = regexp.MustCompile(`^[0-9a-f]{32}$`)

type windowsRelayFloorLineageRecord struct {
	Schema    int                 `json:"schema"`
	Phase     string              `json:"phase"`
	Sequence  uint64              `json:"sequence"`
	Operation string              `json:"operation"`
	Prior     string              `json:"prior"`
	Before    string              `json:"before"`
	After     string              `json:"after"`
	BeforeRaw []byte              `json:"beforeRaw,omitempty"`
	AfterRaw  []byte              `json:"afterRaw,omitempty"`
	Command   *relayfloor.Command `json:"command,omitempty"`
	MAC       string              `json:"mac"`
}

func windowsRelayFloorRecordMAC(key [32]byte, record windowsRelayFloorLineageRecord) (string, error) {
	record.MAC = ""
	encoded, err := json.Marshal(record)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("pawtalk/windows/relay-floor-lineage/v1\x00"))
	_, _ = mac.Write(encoded)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// rejectDuplicateJSON checks duplicate names at every depth. encoding/json's
// ordinary map decoder silently accepts duplicate security fields.
func rejectDuplicateJSON(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var parse func() error
	parse = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for decoder.More() {
				nameToken, err := decoder.Token()
				if err != nil {
					return err
				}
				name, ok := nameToken.(string)
				if !ok || seen[name] {
					return errWindowsRelayFloorAtomic
				}
				seen[name] = true
				if err := parse(); err != nil {
					return err
				}
			}
		case '[':
			for decoder.More() {
				if err := parse(); err != nil {
					return err
				}
			}
		default:
			return errWindowsRelayFloorAtomic
		}
		end, err := decoder.Token()
		expected := json.Delim('}')
		if delim == '[' {
			expected = ']'
		}
		if err != nil || end != expected {
			return errWindowsRelayFloorAtomic
		}
		return nil
	}
	if err := parse(); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errWindowsRelayFloorAtomic
	}
	return nil
}

// A deliberately limited transition: preserve the entire authority and only
// raise the minimum protocol by one. Other transition kinds need their own
// native business validation before they can use the journal.
func planWindowsRelayFloorProtocolPromotion(raw []byte, project, operation string, target int) ([]byte, error) {
	if len(raw) == 0 || len(raw) > 4096 || !windowsRelayFloorProject.MatchString(project) ||
		!windowsRelayFloorOperation.MatchString(operation) || target < 2 || target > 65535 ||
		rejectDuplicateJSON(raw) != nil {
		return nil, errWindowsRelayFloorAtomic
	}
	var floor map[string]json.RawMessage
	if err := json.Unmarshal(raw, &floor); err != nil || len(floor) != 4 {
		return nil, errWindowsRelayFloorAtomic
	}
	for _, field := range []string{"schema", "project", "minimumProtocol", "authority"} {
		if len(floor[field]) == 0 {
			return nil, errWindowsRelayFloorAtomic
		}
	}
	var schema, current int
	var actualProject string
	var authority map[string]json.RawMessage
	if json.Unmarshal(floor["schema"], &schema) != nil || schema != 2 ||
		json.Unmarshal(floor["project"], &actualProject) != nil || actualProject != project ||
		json.Unmarshal(floor["minimumProtocol"], &current) != nil || current+1 != target ||
		json.Unmarshal(floor["authority"], &authority) != nil || len(authority) != 4 {
		return nil, errWindowsRelayFloorAtomic
	}
	var relayID, generation string
	var committed map[string]json.RawMessage
	if json.Unmarshal(authority["relayId"], &relayID) != nil || !validWindowsRelayFloorDigest(relayID) ||
		json.Unmarshal(authority["generation"], &generation) != nil || !validWindowsRelayFloorDigest(generation) ||
		json.Unmarshal(authority["committed"], &committed) != nil || len(committed) != 3 ||
		!bytes.Equal(bytes.TrimSpace(authority["pending"]), []byte("null")) {
		return nil, errWindowsRelayFloorAtomic
	}
	var revision uint64
	var headOperation, headDigest string
	if json.Unmarshal(committed["revision"], &revision) != nil || revision == 0 || revision > 1<<53-1 ||
		json.Unmarshal(committed["operation"], &headOperation) != nil || !validWindowsRelayFloorDigest(headOperation) ||
		json.Unmarshal(committed["digest"], &headDigest) != nil || !validWindowsRelayFloorDigest(headDigest) {
		return nil, errWindowsRelayFloorAtomic
	}
	floor["minimumProtocol"] = json.RawMessage([]byte(strconv.Itoa(target)))
	output, err := json.Marshal(floor)
	if err != nil || len(output) > 4096 {
		return nil, errWindowsRelayFloorAtomic
	}
	return append(output, '\n'), nil
}

func validWindowsRelayFloorBaseline(raw []byte, operation string) bool {
	if !windowsRelayFloorOperation.MatchString(operation) {
		return false
	}
	// First native activation may start from the exact unspent genesis F.
	// It still requires the separate live-Host predicate at baseline creation.
	floor, err := relayfloor.Decode(raw)
	if err == nil && floor.Authority.GenesisAvailable != nil && *floor.Authority.GenesisAvailable &&
		floor.Authority.Pending == nil && floor.Authority.Quarantined == nil && floor.Authority.Reset == nil &&
		floor.Authority.Committed.Revision == 1 {
		return true
	}
	var header struct {
		Project         string `json:"project"`
		MinimumProtocol int    `json:"minimumProtocol"`
	}
	if json.Unmarshal(raw, &header) != nil || header.MinimumProtocol >= 65535 {
		return false
	}
	_, err = planWindowsRelayFloorProtocolPromotion(raw, header.Project, operation, header.MinimumProtocol+1)
	return err == nil
}

func (dir *windowsRelayFloorDirectory) readLineage() ([]windowsRelayFloorLineageRecord, error) {
	path := filepath.Join(dir.path, windowsRelayFloorLineageFilename)
	handle, err := windows.CreateFile(wide(path), windows.GENERIC_READ|windows.READ_CONTROL,
		windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.Join(errWindowsRelayFloorAtomic, err)
	}
	if _, exact := windowsRelayFinalLaunchPath(handle, path, false); !exact {
		_ = windows.CloseHandle(handle)
		return nil, errWindowsRelayFloorAtomic
	}
	if _, err := windowsRelayRetirementObject(handle, false); err != nil || !dir.verify(handle) {
		_ = windows.CloseHandle(handle)
		return nil, errWindowsRelayFloorAtomic
	}
	file := os.NewFile(uintptr(handle), path)
	raw, readErr := io.ReadAll(io.LimitReader(file, windowsRelayFloorLineageMaxBytes+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(raw) > windowsRelayFloorLineageMaxBytes {
		return nil, errors.Join(errWindowsRelayFloorAtomic, readErr, closeErr)
	}
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return nil, errWindowsRelayFloorAtomic
	}
	lines := bytes.Split(raw[:len(raw)-1], []byte{'\n'})
	records := make([]windowsRelayFloorLineageRecord, 0, len(lines))
	for _, line := range lines {
		if len(line) == 0 || len(line) > windowsRelayFloorLineageLineMaxBytes || rejectDuplicateJSON(line) != nil {
			return nil, errWindowsRelayFloorAtomic
		}
		var record windowsRelayFloorLineageRecord
		if json.Unmarshal(line, &record) != nil {
			return nil, errWindowsRelayFloorAtomic
		}
		canonical, _ := json.Marshal(record)
		if !bytes.Equal(canonical, line) {
			return nil, errWindowsRelayFloorAtomic
		}
		records = append(records, record)
	}
	return records, nil
}

func windowsRelayFloorLineageBytes(records []windowsRelayFloorLineageRecord) ([]byte, error) {
	var output []byte
	for _, record := range records {
		line, err := json.Marshal(record)
		if err != nil || len(line) > windowsRelayFloorLineageLineMaxBytes ||
			len(output)+len(line)+1 > windowsRelayFloorLineageMaxBytes {
			return nil, errWindowsRelayFloorAtomic
		}
		output = append(output, line...)
		output = append(output, '\n')
	}
	return output, nil
}

// Recheck the entire previously authenticated prefix using the exclusive file
// handle. OPEN_EXISTING forbids recreation after a lost journal; the baseline
// is the only CREATE_NEW operation. A matching last record alone is insufficient.
func (dir *windowsRelayFloorDirectory) appendLineage(record windowsRelayFloorLineageRecord,
	expected []windowsRelayFloorLineageRecord, key [32]byte) error {
	if dir == nil || !dir.writable || key == [32]byte{} ||
		(expected != nil && verifyWindowsRelayFloorLineage(expected, key) != nil) {
		return errWindowsRelayFloorAtomic
	}
	candidate := append(append([]windowsRelayFloorLineageRecord(nil), expected...), record)
	if verifyWindowsRelayFloorLineage(candidate, key) != nil {
		return errWindowsRelayFloorAtomic
	}
	expectedBytes, err := windowsRelayFloorLineageBytes(expected)
	if err != nil {
		return err
	}
	candidateBytes, err := windowsRelayFloorLineageBytes(candidate)
	if err != nil {
		return err
	}
	path := filepath.Join(dir.path, windowsRelayFloorLineageFilename)
	mode := uint32(windows.OPEN_EXISTING)
	if expected == nil {
		mode = windows.CREATE_NEW
	}
	handle, err := windows.CreateFile(wide(path), windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL,
		0, dir.security, mode, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_WRITE_THROUGH, 0)
	if err != nil {
		return errors.Join(errWindowsRelayFloorAtomic, err)
	}
	if _, exact := windowsRelayFinalLaunchPath(handle, path, false); !exact {
		_ = windows.CloseHandle(handle)
		return errWindowsRelayFloorAtomic
	}
	if _, err := windowsRelayRetirementObject(handle, false); err != nil || !dir.verify(handle) {
		_ = windows.CloseHandle(handle)
		return errWindowsRelayFloorAtomic
	}
	file := os.NewFile(uintptr(handle), path)
	prior, err := io.ReadAll(io.LimitReader(file, windowsRelayFloorLineageMaxBytes+1))
	if err != nil || !bytes.Equal(prior, expectedBytes) {
		_ = file.Close()
		return errWindowsRelayFloorAtomic
	}
	if _, err := file.Seek(0, io.SeekEnd); err != nil {
		_ = file.Close()
		return errors.Join(errWindowsRelayFloorAtomic, err)
	}
	addition := candidateBytes[len(expectedBytes):]
	n, writeErr := file.Write(addition)
	if writeErr == nil && n == len(addition) {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil || n != len(addition) {
		return errors.Join(errWindowsRelayFloorAtomic, writeErr, closeErr)
	}
	if err := windows.FlushFileBuffers(dir.handle); err != nil {
		return err
	}
	confirmed, err := dir.readLineage()
	if err != nil || verifyWindowsRelayFloorLineage(confirmed, key) != nil {
		// A failed post-write read is an ambiguous commit, never a success.
		return errWindowsRelayFloorAtomic
	}
	confirmedBytes, err := windowsRelayFloorLineageBytes(confirmed)
	if err != nil || !bytes.Equal(confirmedBytes, candidateBytes) {
		return errWindowsRelayFloorAtomic
	}
	return nil
}

func windowsRelayFloorLineageHash(record windowsRelayFloorLineageRecord) string {
	raw, _ := json.Marshal(record)
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}

// Every record is authenticated and chained. A dangling intent is permitted
// only at the tail and must be resolved against actual F before another change.
func verifyWindowsRelayFloorLineage(records []windowsRelayFloorLineageRecord, key [32]byte) error {
	if key == [32]byte{} || len(records) == 0 {
		return errWindowsRelayFloorAtomic
	}
	prior := hex.EncodeToString(make([]byte, 32))
	operations := map[string]bool{}
	var currentRaw []byte
	for index, record := range records {
		if record.Schema != 1 || record.Sequence != uint64(index+1) || record.Prior != prior ||
			!windowsRelayFloorOperation.MatchString(record.Operation) {
			return errWindowsRelayFloorAtomic
		}
		mac, err := windowsRelayFloorRecordMAC(key, record)
		given, decodeErr := hex.DecodeString(record.MAC)
		expected, _ := hex.DecodeString(mac)
		if err != nil || decodeErr != nil || !hmac.Equal(given, expected) {
			return errWindowsRelayFloorAtomic
		}
		switch record.Phase {
		case "BASELINE":
			if index != 0 || record.Before != record.After ||
				record.Command != nil ||
				!validWindowsRelayFloorRaw(record.BeforeRaw, record.Before) ||
				!bytes.Equal(record.BeforeRaw, record.AfterRaw) ||
				!validWindowsRelayFloorBaseline(record.BeforeRaw, record.Operation) {
				return errWindowsRelayFloorAtomic
			}
			currentRaw = record.AfterRaw
			operations[record.Operation] = true
		case "INTENT":
			if index == 0 || records[index-1].Phase == "INTENT" ||
				record.Before != records[index-1].After || operations[record.Operation] ||
				!validWindowsRelayFloorRaw(record.BeforeRaw, record.Before) ||
				!validWindowsRelayFloorRaw(record.AfterRaw, record.After) ||
				!bytes.Equal(record.BeforeRaw, currentRaw) {
				return errWindowsRelayFloorAtomic
			}
			var planned []byte
			var err error
			if record.Command == nil {
				var successor struct {
					Project         string `json:"project"`
					MinimumProtocol int    `json:"minimumProtocol"`
				}
				if json.Unmarshal(record.AfterRaw, &successor) != nil {
					return errWindowsRelayFloorAtomic
				}
				planned, err = planWindowsRelayFloorProtocolPromotion(record.BeforeRaw,
					successor.Project, record.Operation, successor.MinimumProtocol)
			} else {
				planned, err = relayfloor.Plan(record.BeforeRaw, *record.Command)
			}
			if err != nil || !bytes.Equal(planned, record.AfterRaw) {
				return errWindowsRelayFloorAtomic
			}
			operations[record.Operation] = true
		case "APPLIED":
			if index == 0 || records[index-1].Phase != "INTENT" ||
				record.Command != nil ||
				record.Operation != records[index-1].Operation ||
				record.Before != records[index-1].Before || record.After != records[index-1].After ||
				len(record.BeforeRaw) != 0 || len(record.AfterRaw) != 0 {
				return errWindowsRelayFloorAtomic
			}
			currentRaw = records[index-1].AfterRaw
		default:
			return errWindowsRelayFloorAtomic
		}
		prior = windowsRelayFloorLineageHash(record)
	}
	return nil
}

func validWindowsRelayFloorRaw(raw []byte, digest string) bool {
	return len(raw) > 0 && len(raw) <= windowsRelayFloorLineageRawMaxBytes &&
		validWindowsRelayFloorDigest(digest) && windowsRelayFloorDigest(raw) == digest
}

func validWindowsRelayFloorDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(decoded) == value
}

func windowsRelayFloorDigest(raw []byte) string {
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}

func windowsRelayFloorNextRecord(records []windowsRelayFloorLineageRecord, phase, operation, before, after string, beforeRaw, afterRaw []byte, key [32]byte) (windowsRelayFloorLineageRecord, error) {
	prior := hex.EncodeToString(make([]byte, 32))
	if len(records) > 0 {
		prior = windowsRelayFloorLineageHash(records[len(records)-1])
	}
	record := windowsRelayFloorLineageRecord{Schema: 1, Phase: phase, Sequence: uint64(len(records) + 1),
		Operation: operation, Prior: prior, Before: before, After: after,
		BeforeRaw: append([]byte(nil), beforeRaw...), AfterRaw: append([]byte(nil), afterRaw...)}
	mac, err := windowsRelayFloorRecordMAC(key, record)
	record.MAC = mac
	return record, err
}

// Baseline creation is explicit, never attempted by a normal transition or
// recovery. The caller must independently verify a live Host installation.
// No production caller supplies that verification yet.
func (dir *windowsRelayFloorDirectory) establishVerifiedLineage(operation string, key [32]byte, verifyLive func([]byte) bool) error {
	if dir == nil || !dir.writable || key == [32]byte{} || !windowsRelayFloorOperation.MatchString(operation) || verifyLive == nil {
		return errWindowsRelayFloorAtomic
	}
	records, err := dir.readLineage()
	if err != nil || records != nil {
		return errWindowsRelayFloorAtomic
	}
	raw, err := dir.readCurrent()
	if err != nil || len(raw) == 0 || len(raw) > windowsRelayFloorLineageRawMaxBytes ||
		!validWindowsRelayFloorBaseline(raw, operation) || verifyLive(raw) != true {
		return errWindowsRelayFloorAtomic
	}
	digest := windowsRelayFloorDigest(raw)
	record, err := windowsRelayFloorNextRecord(nil, "BASELINE", operation, digest, digest, raw, raw, key)
	if err != nil {
		return err
	}
	return dir.appendLineage(record, nil, key)
}

type windowsRelayFloorSnapshotState uint8

const (
	windowsRelayFloorClean windowsRelayFloorSnapshotState = iota + 1
	windowsRelayFloorIntentBefore
	windowsRelayFloorIntentAfter
)

type windowsRelayFloorSnapshot struct {
	raw     []byte
	records []windowsRelayFloorLineageRecord
	state   windowsRelayFloorSnapshotState
}

// Read F and its complete authenticated lineage under the already-held native
// directory lock. A valid journal by itself cannot establish the current F:
// after APPLIED, an older but otherwise valid F is a rollback violation.
func (dir *windowsRelayFloorDirectory) readVerifiedSnapshot(key [32]byte) (windowsRelayFloorSnapshot, error) {
	denied := windowsRelayFloorSnapshot{}
	if dir == nil || key == [32]byte{} {
		return denied, errWindowsRelayFloorAtomic
	}
	records, err := dir.readLineage()
	if err != nil || verifyWindowsRelayFloorLineage(records, key) != nil {
		return denied, errWindowsRelayFloorAtomic
	}
	raw, err := dir.readCurrent()
	if err != nil || len(raw) == 0 {
		return denied, errWindowsRelayFloorAtomic
	}
	last := records[len(records)-1]
	snapshot := windowsRelayFloorSnapshot{raw: raw, records: records}
	switch last.Phase {
	case "BASELINE":
		if !bytes.Equal(raw, last.AfterRaw) {
			return denied, errWindowsRelayFloorAtomic
		}
		snapshot.state = windowsRelayFloorClean
	case "APPLIED":
		if len(records) < 3 || !bytes.Equal(raw, records[len(records)-2].AfterRaw) {
			return denied, errWindowsRelayFloorAtomic
		}
		snapshot.state = windowsRelayFloorClean
	case "INTENT":
		if bytes.Equal(raw, last.BeforeRaw) {
			snapshot.state = windowsRelayFloorIntentBefore
		} else if bytes.Equal(raw, last.AfterRaw) {
			snapshot.state = windowsRelayFloorIntentAfter
		} else {
			return denied, errWindowsRelayFloorAtomic
		}
	default:
		return denied, errWindowsRelayFloorAtomic
	}
	return snapshot, nil
}

// The only executable transition in this prototype raises minimumProtocol by
// exactly one. It generates F from the verified current bytes itself. A future
// helper must add independent validation for other lifecycle operations.
func (dir *windowsRelayFloorDirectory) promoteProtocol(project, operation string, target int, key [32]byte) error {
	if dir == nil || !dir.writable || key == [32]byte{} {
		return errWindowsRelayFloorAtomic
	}
	snapshot, err := dir.readVerifiedSnapshot(key)
	if err != nil {
		return err
	}
	records, current := snapshot.records, snapshot.raw
	last := records[len(records)-1]
	if last.Phase == "INTENT" {
		if last.Operation != operation {
			return errWindowsRelayFloorAtomic
		}
		// Revalidate the original business transition even if F already matches
		// the planned successor. A valid MAC is not a valid lifecycle command.
		planned, err := planWindowsRelayFloorProtocolPromotion(last.BeforeRaw, project, operation, target)
		if err != nil || !bytes.Equal(planned, last.AfterRaw) {
			return errWindowsRelayFloorAtomic
		}
		if snapshot.state == windowsRelayFloorIntentBefore {
			var expected [32]byte
			decoded, _ := hex.DecodeString(last.Before)
			copy(expected[:], decoded)
			if err := dir.writeCAS(expected, last.AfterRaw); err != nil {
				return err
			}
		} else if snapshot.state != windowsRelayFloorIntentAfter {
			return errWindowsRelayFloorAtomic
		}
		return dir.completeFloorIntent(records, key)
	}
	if last.Phase != "BASELINE" && last.Phase != "APPLIED" {
		return errWindowsRelayFloorAtomic
	}
	if last.After != windowsRelayFloorDigest(current) {
		return errWindowsRelayFloorAtomic
	}
	if last.Phase == "APPLIED" && last.Operation == operation {
		intent := records[len(records)-2]
		planned, err := planWindowsRelayFloorProtocolPromotion(intent.BeforeRaw, project, operation, target)
		if err != nil || !bytes.Equal(planned, intent.AfterRaw) || !bytes.Equal(current, intent.AfterRaw) {
			return errWindowsRelayFloorAtomic
		}
		return nil
	}
	for _, record := range records {
		if record.Operation == operation {
			return errWindowsRelayFloorAtomic
		}
	}
	after, err := planWindowsRelayFloorProtocolPromotion(current, project, operation, target)
	if err != nil {
		return err
	}
	beforeHash, afterHash := windowsRelayFloorDigest(current), windowsRelayFloorDigest(after)
	intent, err := windowsRelayFloorNextRecord(records, "INTENT", operation, beforeHash, afterHash, current, after, key)
	if err != nil {
		return err
	}
	if err := dir.appendLineage(intent, records, key); err != nil {
		return err
	}
	records = append(records, intent)
	var expected [32]byte
	expected = sha256.Sum256(current)
	if err := dir.writeCAS(expected, after); err != nil {
		return err
	}
	return dir.completeFloorIntent(records, key)
}

// applyLifecycle is an isolated native transition primitive. A future Host
// entry point must establish the exact live Server/payload predicate and the
// single-writer cutover before calling it. It never accepts raw successor F.
func (dir *windowsRelayFloorDirectory) applyLifecycle(operation string, command relayfloor.Command, key [32]byte) error {
	if dir == nil || !dir.writable || key == [32]byte{} || !windowsRelayFloorOperation.MatchString(operation) {
		return errWindowsRelayFloorAtomic
	}
	snapshot, err := dir.readVerifiedSnapshot(key)
	if err != nil {
		return err
	}
	records, current := snapshot.records, snapshot.raw
	last := records[len(records)-1]
	if last.Phase == "INTENT" {
		if last.Operation != operation || last.Command == nil || *last.Command != command {
			return errWindowsRelayFloorAtomic
		}
		planned, err := relayfloor.Plan(last.BeforeRaw, command)
		if err != nil || !bytes.Equal(planned, last.AfterRaw) {
			return errWindowsRelayFloorAtomic
		}
		if snapshot.state == windowsRelayFloorIntentBefore {
			var expected [32]byte
			decoded, _ := hex.DecodeString(last.Before)
			copy(expected[:], decoded)
			if err := dir.writeCAS(expected, last.AfterRaw); err != nil {
				return err
			}
		} else if snapshot.state != windowsRelayFloorIntentAfter {
			return errWindowsRelayFloorAtomic
		}
		return dir.completeFloorIntent(records, key)
	}
	if last.Phase != "BASELINE" && last.Phase != "APPLIED" {
		return errWindowsRelayFloorAtomic
	}
	if last.After != windowsRelayFloorDigest(current) {
		return errWindowsRelayFloorAtomic
	}
	if last.Phase == "APPLIED" && last.Operation == operation {
		intent := records[len(records)-2]
		if intent.Command == nil || *intent.Command != command {
			return errWindowsRelayFloorAtomic
		}
		planned, err := relayfloor.Plan(intent.BeforeRaw, command)
		if err != nil || !bytes.Equal(planned, intent.AfterRaw) || !bytes.Equal(current, intent.AfterRaw) {
			return errWindowsRelayFloorAtomic
		}
		return nil
	}
	for _, record := range records {
		if record.Operation == operation {
			return errWindowsRelayFloorAtomic
		}
	}
	after, err := relayfloor.Plan(current, command)
	if err != nil {
		return errWindowsRelayFloorAtomic
	}
	beforeHash, afterHash := windowsRelayFloorDigest(current), windowsRelayFloorDigest(after)
	intent, err := windowsRelayFloorNextRecord(records, "INTENT", operation, beforeHash, afterHash, current, after, key)
	if err != nil {
		return err
	}
	intent.Command = &command
	intent.MAC, err = windowsRelayFloorRecordMAC(key, intent)
	if err != nil {
		return err
	}
	if err := dir.appendLineage(intent, records, key); err != nil {
		return err
	}
	var expected [32]byte
	decoded, _ := hex.DecodeString(beforeHash)
	copy(expected[:], decoded)
	if err := dir.writeCAS(expected, after); err != nil {
		return err
	}
	return dir.completeFloorIntent(append(records, intent), key)
}

func (dir *windowsRelayFloorDirectory) completeFloorIntent(records []windowsRelayFloorLineageRecord, key [32]byte) error {
	if dir == nil || !dir.writable || len(records) == 0 {
		return errWindowsRelayFloorAtomic
	}
	intent := records[len(records)-1]
	committed, err := dir.readCurrent()
	if err != nil || !bytes.Equal(committed, intent.AfterRaw) {
		return errWindowsRelayFloorAtomic
	}
	applied, err := windowsRelayFloorNextRecord(records, "APPLIED", intent.Operation, intent.Before, intent.After, nil, nil, key)
	if err != nil {
		return err
	}
	if err := dir.appendLineage(applied, records, key); err != nil {
		return err
	}
	return nil
}
