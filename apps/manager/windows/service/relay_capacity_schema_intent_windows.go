//go:build windows

package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

var errWindowsRelayCapacitySchemaIntent = errors.New("Windows Relay capacity first schema intent is unavailable")

const windowsRelayCapacitySchemaVirgin = "relay-capacity-schema.virgin"
const windowsRelayCapacitySchemaKey = "relay-capacity-schema.key"
const windowsRelayCapacitySchemaPrepared = "relay-capacity-schema.prepared"
const windowsRelayCapacitySchemaConfirmed = "relay-capacity-schema.confirmed"
const windowsRelayCapacitySchemaDDL = "c00753fff0a1ba8d04c1c882ea5ba2ac3cbba41579168ccb02bda2c0d6b6422c"

type windowsRelayCapacitySchemaRecord struct {
	SchemaVersion   string `json:"schemaVersion"`
	Project         string `json:"project"`
	HostAuthorityID string `json:"hostAuthorityID"`
	AuthorityEpoch  string `json:"authorityEpoch"`
	RelayID         string `json:"relayID"`
	Generation      string `json:"relayGeneration"`
	Operation       string `json:"operationID"`
	Runtime         string `json:"runtimeInstanceID"`
	Session         string `json:"sessionNonce"`
	FRevision       string `json:"fRevision"`
	FOperation      string `json:"fOperation"`
	FDigest         string `json:"fDigest"`
	DDLDigest       string `json:"ddlDigest"`
	Phase           string `json:"phase"`
	PreviousDigest  string `json:"previousRecordDigest"`
	RecordDigest    string `json:"recordDigest"`
	RecordMAC       string `json:"recordMAC"`
}

type windowsRelayCapacitySchemaJournal struct {
	identity *windowsRelayCapacityHostIdentity
	root     string
	owner    *windows.SID
	key      [32]byte
}

func (j *windowsRelayCapacitySchemaJournal) seal(record *windowsRelayCapacitySchemaRecord) {
	record.RecordDigest, record.RecordMAC = "", ""
	raw, _ := json.Marshal(record)
	preimage := append([]byte("pawtalk/relay-capacity/schema-record/v1\x00"), raw...)
	digest := sha256.Sum256(preimage)
	record.RecordDigest = hex.EncodeToString(digest[:])
	mac := hmac.New(sha256.New, j.key[:])
	mac.Write(preimage)
	record.RecordMAC = hex.EncodeToString(mac.Sum(nil))
}

func (j *windowsRelayCapacitySchemaJournal) readRecord(name, phase string) (*windowsRelayCapacitySchemaRecord, error) {
	raw, err := windowsRelayCapacityReadProtected(filepath.Join(j.root, name), j.owner, 2048)
	if err != nil {
		return nil, err
	}
	var record windowsRelayCapacitySchemaRecord
	if json.Unmarshal(raw, &record) != nil || record.Phase != phase || record.SchemaVersion != "1" ||
		record.Project != j.identity.record.Project ||
		record.HostAuthorityID != j.identity.record.HostAuthorityID ||
		record.AuthorityEpoch != j.identity.record.AuthorityEpoch ||
		record.DDLDigest != windowsRelayCapacitySchemaDDL ||
		!windowsRelayLaunchHex(record.RelayID, 64) || !windowsRelayLaunchHex(record.Generation, 64) ||
		!windowsRelayLaunchHex(record.Operation, 64) || !windowsRelayLaunchHex(record.Runtime, 64) ||
		!windowsRelayLaunchHex(record.Session, 64) || !windowsRelayLaunchHex(record.FOperation, 64) ||
		!windowsRelayLaunchHex(record.FDigest, 64) || !validWindowsRelayCapacityDecimal(record.FRevision) {
		return nil, errWindowsRelayCapacitySchemaIntent
	}
	canonical, _ := json.Marshal(record)
	if !bytes.Equal(raw, canonical) {
		return nil, errWindowsRelayCapacitySchemaIntent
	}
	check := record
	j.seal(&check)
	if !hmac.Equal([]byte(record.RecordDigest), []byte(check.RecordDigest)) ||
		!hmac.Equal([]byte(record.RecordMAC), []byte(check.RecordMAC)) {
		return nil, errWindowsRelayCapacitySchemaIntent
	}
	return &record, nil
}

// Read never creates recovery evidence. A lost virgin marker or one of a
// committed pair is quarantine, including after a Server volume restore.
func (j *windowsRelayCapacitySchemaJournal) read() (string, *windowsRelayCapacitySchemaRecord, error) {
	if j == nil || j.identity == nil || j.owner == nil || j.key == [32]byte{} {
		return "", nil, errWindowsRelayCapacitySchemaIntent
	}
	current, err := openWindowsRelayCapacityHostIdentity(j.identity.control, j.identity.record.Project, j.owner)
	if err != nil || current.record != j.identity.record {
		return "", nil, errWindowsRelayCapacitySchemaIntent
	}
	key, err := windowsRelayCapacityReadProtected(filepath.Join(j.root, windowsRelayCapacitySchemaKey), j.owner, 32)
	if err != nil || len(key) != 32 || subtle.ConstantTimeCompare(key, j.key[:]) != 1 {
		return "", nil, errWindowsRelayCapacitySchemaIntent
	}
	var virgin, prepared, confirmed bool
	for index, name := range []string{windowsRelayCapacitySchemaVirgin, windowsRelayCapacitySchemaPrepared, windowsRelayCapacitySchemaConfirmed} {
		_, err := os.Lstat(filepath.Join(j.root, name))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", nil, errWindowsRelayCapacitySchemaIntent
		}
		if err == nil {
			switch index {
			case 0:
				virgin = true
			case 1:
				prepared = true
			case 2:
				confirmed = true
			}
		}
	}
	if virgin && !prepared && !confirmed {
		raw, err := windowsRelayCapacityReadProtected(filepath.Join(j.root, windowsRelayCapacitySchemaVirgin), j.owner, 32)
		if err != nil || len(raw) != 32 {
			return "", nil, errWindowsRelayCapacitySchemaIntent
		}
		return "VIRGIN", nil, nil
	}
	if virgin || !prepared {
		return "", nil, errWindowsRelayCapacitySchemaIntent
	}
	first, err := j.readRecord(windowsRelayCapacitySchemaPrepared, "SCHEMA_PREPARED")
	if err != nil || first.PreviousDigest != "" {
		return "", nil, errWindowsRelayCapacitySchemaIntent
	}
	if !confirmed {
		return "SCHEMA_PREPARED", first, nil
	}
	second, err := j.readRecord(windowsRelayCapacitySchemaConfirmed, "SCHEMA_CONFIRMED")
	if err != nil || second.PreviousDigest != first.RecordDigest {
		return "", nil, errWindowsRelayCapacitySchemaIntent
	}
	compare := *second
	compare.Phase = first.Phase
	compare.PreviousDigest = first.PreviousDigest
	j.seal(&compare)
	if compare != *first {
		return "", nil, errWindowsRelayCapacitySchemaIntent
	}
	return "SCHEMA_CONFIRMED", second, nil
}

func openWindowsRelayCapacitySchemaJournal(identity *windowsRelayCapacityHostIdentity,
	owner *windows.SID) (*windowsRelayCapacitySchemaJournal, error) {
	if identity == nil || owner == nil {
		return nil, errWindowsRelayCapacitySchemaIntent
	}
	root, valid := windowsRelayCapacityProtectedRoot(identity.control, windowsRelayCapacitySchemaRoot)
	if !valid {
		return nil, errWindowsRelayCapacitySchemaIntent
	}
	handle, err := windowsRelayCapacityOpenProtected(root, owner, true, false)
	if err != nil {
		return nil, errWindowsRelayCapacitySchemaIntent
	}
	windows.CloseHandle(handle)
	rawKey, err := windowsRelayCapacityReadProtected(filepath.Join(root, windowsRelayCapacitySchemaKey), owner, 32)
	if err != nil || len(rawKey) != 32 {
		return nil, errWindowsRelayCapacitySchemaIntent
	}
	var key [32]byte
	copy(key[:], rawKey)
	if key == [32]byte{} {
		return nil, errWindowsRelayCapacitySchemaIntent
	}
	j := &windowsRelayCapacitySchemaJournal{identity: identity, root: root, owner: owner, key: key}
	if _, _, err := j.read(); err != nil {
		return nil, err
	}
	return j, nil
}

// The installed caller supplies preobserved, exact-process F+ABSENT proof
// and holds the shared Host operation lock. No Server IPC occurs under it.
func (j *windowsRelayCapacitySchemaJournal) prepare(lease *windowsRelayHostOperationLease,
	record windowsRelayCapacitySchemaRecord, verifiedCurrentF, verifiedAbsent func(windowsRelayCapacitySchemaRecord) bool) error {
	if j == nil || lease == nil || lease.file == 0 || lease.control != j.identity.control ||
		verifiedCurrentF == nil || verifiedAbsent == nil {
		return errWindowsRelayCapacitySchemaIntent
	}
	phase, _, err := j.read()
	if err != nil || phase != "VIRGIN" {
		return errWindowsRelayCapacitySchemaIntent
	}
	record.SchemaVersion = "1"
	record.Project = j.identity.record.Project
	record.HostAuthorityID = j.identity.record.HostAuthorityID
	record.AuthorityEpoch = j.identity.record.AuthorityEpoch
	record.DDLDigest = windowsRelayCapacitySchemaDDL
	record.Phase = "SCHEMA_PREPARED"
	record.PreviousDigest = ""
	if !windowsRelayLaunchHex(record.RelayID, 64) || !windowsRelayLaunchHex(record.Generation, 64) ||
		!windowsRelayLaunchHex(record.Operation, 64) || !windowsRelayLaunchHex(record.Runtime, 64) ||
		!windowsRelayLaunchHex(record.Session, 64) || !windowsRelayLaunchHex(record.FOperation, 64) ||
		!windowsRelayLaunchHex(record.FDigest, 64) || !validWindowsRelayCapacityDecimal(record.FRevision) {
		return errWindowsRelayCapacitySchemaIntent
	}
	intent, err := windowsRelayCapacityReadFirstIntent(j.identity.control, j.identity.record.Project, j.owner)
	if err != nil || intent.RecordDigest != j.identity.record.IntentDigest ||
		record.RelayID != intent.RelayID || record.Generation != intent.Generation ||
		record.Runtime != intent.RuntimeID || record.Operation != intent.OperationID ||
		record.FRevision != intent.FRevision || record.FOperation != intent.FOperation || record.FDigest != intent.FDigest {
		return errWindowsRelayCapacitySchemaIntent
	}
	j.seal(&record)
	if !verifiedCurrentF(record) || !verifiedAbsent(record) {
		return errWindowsRelayCapacitySchemaIntent
	}
	// Retire virginity before publishing a Server schema permit. A crash
	// here is deliberately unrecoverable without independent evidence.
	if err := os.Remove(filepath.Join(j.root, windowsRelayCapacitySchemaVirgin)); err != nil {
		return errWindowsRelayCapacitySchemaIntent
	}
	if err := windowsRelayCapacityFlushRoot(j.root, j.owner); err != nil {
		return errWindowsRelayCapacitySchemaIntent
	}
	raw, _ := json.Marshal(record)
	if err := windowsRelayCapacityCreateProtected(filepath.Join(j.root, windowsRelayCapacitySchemaPrepared), j.owner, raw); err != nil {
		return errWindowsRelayCapacitySchemaIntent
	}
	return windowsRelayCapacityFlushRoot(j.root, j.owner)
}

func (j *windowsRelayCapacitySchemaJournal) confirm(lease *windowsRelayHostOperationLease,
	prepared windowsRelayCapacitySchemaRecord, verifiedCurrentF, verifiedEmpty func(windowsRelayCapacitySchemaRecord) bool) error {
	if j == nil || lease == nil || lease.file == 0 || lease.control != j.identity.control ||
		verifiedCurrentF == nil || verifiedEmpty == nil {
		return errWindowsRelayCapacitySchemaIntent
	}
	phase, current, err := j.read()
	if err != nil || phase != "SCHEMA_PREPARED" || *current != prepared ||
		!verifiedCurrentF(prepared) || !verifiedEmpty(prepared) {
		return errWindowsRelayCapacitySchemaIntent
	}
	confirmed := prepared
	confirmed.Phase = "SCHEMA_CONFIRMED"
	confirmed.PreviousDigest = prepared.RecordDigest
	j.seal(&confirmed)
	raw, _ := json.Marshal(confirmed)
	if err := windowsRelayCapacityCreateProtected(filepath.Join(j.root, windowsRelayCapacitySchemaConfirmed), j.owner, raw); err != nil {
		return errWindowsRelayCapacitySchemaIntent
	}
	return windowsRelayCapacityFlushRoot(j.root, j.owner)
}
