//go:build windows

package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// The frame format is shared with the Linux Host journal. This layer only
// authenticates durable bytes; it never grants capacity or opens the Relay.
var errWindowsRelayCapacityPolicyJournal = errors.New("Windows Relay capacity policy journal is unavailable")

const (
	windowsRelayCapacityWitnessRoot      = "pawtalk-relay-capacity-witness"
	windowsRelayCapacityPolicyFile       = "relay-capacity-policy.journal"
	windowsRelayCapacityHeadFile         = "relay-capacity-head.journal"
	windowsRelayCapacityWitnessFile      = "relay-capacity-witness.journal"
	windowsRelayCapacityAnchorFile       = "relay-capacity-authority-anchor.journal"
	windowsRelayCapacityPolicyKey        = "relay-capacity.key"
	windowsRelayCapacityJournalMaxRecord = 8192
	windowsRelayCapacityJournalMaxFile   = 64 << 20
)

var windowsRelayCapacityJournalMagic = []byte{'P', 'T', 'C', 'A', 'P', 'J', '1', 0}

type windowsRelayCapacityPolicyJournal struct {
	control string
	owner   *windows.SID
	key     [32]byte
}

func windowsRelayCapacityJournalPath(control, kind string) (string, error) {
	switch kind {
	case "policy":
		return filepath.Join(control, windowsRelayCapacityPolicyFile), nil
	case "head":
		return filepath.Join(control, windowsRelayCapacityHeadFile), nil
	case "witness":
		root, ok := windowsRelayCapacityProtectedRoot(control, windowsRelayCapacityWitnessRoot)
		if ok {
			return filepath.Join(root, windowsRelayCapacityWitnessFile), nil
		}
	case "anchor":
		return filepath.Join(control, windowsRelayCapacityAnchorFile), nil
	}
	return "", errWindowsRelayCapacityPolicyJournal
}

func windowsRelayCapacityJournalAuth(key [32]byte, kind string, payload []byte) ([]byte, error) {
	if key == [32]byte{} || len(payload) == 0 || len(payload) > windowsRelayCapacityJournalMaxRecord ||
		(kind != "policy" && kind != "head" && kind != "witness" && kind != "anchor" && kind != "command") {
		return nil, errWindowsRelayCapacityPolicyJournal
	}
	domain := []byte("pawtalk/relay-capacity/" + kind + "/journal/v1")
	var length [4]byte
	mac := hmac.New(sha256.New, key[:])
	binary.BigEndian.PutUint32(length[:], uint32(len(domain)))
	_, _ = mac.Write(length[:])
	_, _ = mac.Write(domain)
	binary.BigEndian.PutUint32(length[:], uint32(len(payload)))
	_, _ = mac.Write(length[:])
	_, _ = mac.Write(payload)
	return mac.Sum(nil), nil
}

func windowsRelayCapacityJournalCanonical(payload []byte) bool {
	if rejectDuplicateJSON(payload) != nil {
		return false
	}
	var value map[string]any
	decoder := json.NewDecoder(bytes.NewReader(payload))
	if decoder.Decode(&value) != nil || len(value) == 0 || decoder.Decode(new(any)) != io.EOF {
		return false
	}
	// Capacity records contain strings and nested string maps only. Reject
	// numbers, arrays and booleans before comparing sorted canonical JSON.
	var stringTree func(any) bool
	stringTree = func(node any) bool {
		switch typed := node.(type) {
		case string:
			return true
		case map[string]any:
			for _, child := range typed {
				if !stringTree(child) {
					return false
				}
			}
			return true
		}
		return false
	}
	if !stringTree(value) {
		return false
	}
	canonical, err := json.Marshal(value)
	return err == nil && bytes.Equal(canonical, payload)
}

func windowsRelayCapacityJournalFrame(key [32]byte, kind string, payload []byte) ([]byte, error) {
	if !windowsRelayCapacityJournalCanonical(payload) {
		return nil, errWindowsRelayCapacityPolicyJournal
	}
	tag, err := windowsRelayCapacityJournalAuth(key, kind, payload)
	if err != nil {
		return nil, err
	}
	frame := make([]byte, 0, len(windowsRelayCapacityJournalMagic)+1+4+len(payload)+len(tag)+4)
	frame = append(frame, windowsRelayCapacityJournalMagic...)
	frame = append(frame, 1)
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(payload)))
	frame = append(frame, length[:]...)
	frame = append(frame, payload...)
	frame = append(frame, tag...)
	return append(frame, length[:]...), nil
}

// A partial tail is quarantine evidence, including when a complete preceding
// record exists. It is never silently truncated during ordinary startup.
func windowsRelayCapacityJournalScan(key [32]byte, kind string, raw []byte) ([][]byte, error) {
	var records [][]byte
	for len(raw) != 0 {
		if len(raw) < 13 || !bytes.Equal(raw[:8], windowsRelayCapacityJournalMagic) || raw[8] != 1 {
			return nil, errWindowsRelayCapacityPolicyJournal
		}
		length := binary.BigEndian.Uint32(raw[9:13])
		if length == 0 || length > windowsRelayCapacityJournalMaxRecord {
			return nil, errWindowsRelayCapacityPolicyJournal
		}
		total := 13 + int(length) + sha256.Size + 4
		if len(raw) < total || binary.BigEndian.Uint32(raw[total-4:total]) != length {
			return nil, errWindowsRelayCapacityPolicyJournal
		}
		payload := raw[13 : 13+length]
		tag, err := windowsRelayCapacityJournalAuth(key, kind, payload)
		if err != nil || !hmac.Equal(tag, raw[13+length:total-4]) ||
			!windowsRelayCapacityJournalCanonical(payload) {
			return nil, errWindowsRelayCapacityPolicyJournal
		}
		records = append(records, bytes.Clone(payload))
		raw = raw[total:]
	}
	return records, nil
}

func openWindowsRelayCapacityPolicyJournal(control string, owner *windows.SID) (*windowsRelayCapacityPolicyJournal, error) {
	root, ok := windowsRelayCapacityProtectedRoot(control, windowsRelayCapacityWitnessRoot)
	if !ok || owner == nil || !owner.IsValid() {
		return nil, errWindowsRelayCapacityPolicyJournal
	}
	handle, err := windowsRelayCapacityOpenProtected(root, owner, true, false)
	if err != nil {
		return nil, errWindowsRelayCapacityPolicyJournal
	}
	_ = windows.CloseHandle(handle)
	key, err := windowsRelayCapacityReadProtected(filepath.Join(control, windowsRelayCapacityPolicyKey), owner, 32)
	if err != nil || len(key) != 32 {
		return nil, errWindowsRelayCapacityPolicyJournal
	}
	j := &windowsRelayCapacityPolicyJournal{control: control, owner: owner}
	copy(j.key[:], key)
	clear(key)
	if j.key == [32]byte{} {
		return nil, errWindowsRelayCapacityPolicyJournal
	}
	if _, _, err := j.storageState(); err != nil {
		clear(j.key[:])
		return nil, errWindowsRelayCapacityPolicyJournal
	}
	return j, nil
}

// Caller holds the exact Host operation lock and has separately qualified
// first activation. Any partially created record blocks another initialize.
func initializeWindowsRelayCapacityPolicyJournal(lease *windowsRelayHostOperationLease,
	identity *windowsRelayCapacityHostIdentity, schema *windowsRelayCapacitySchemaJournal,
	owner *windows.SID) (*windowsRelayCapacityPolicyJournal, error) {
	if lease == nil || lease.file == 0 || identity == nil || schema == nil ||
		owner == nil || !owner.IsValid() || lease.control != identity.control ||
		schema.identity == nil || schema.identity.control != identity.control ||
		schema.identity.record != identity.record || schema.owner == nil ||
		schema.owner.String() != owner.String() {
		return nil, errWindowsRelayCapacityPolicyJournal
	}
	phase, _, err := schema.read()
	if err != nil || phase != "SCHEMA_CONFIRMED" {
		return nil, errWindowsRelayCapacityPolicyJournal
	}
	current, err := openWindowsRelayCapacityHostIdentity(identity.control, identity.record.Project, owner)
	if err != nil || current.record != identity.record {
		return nil, errWindowsRelayCapacityPolicyJournal
	}
	root, ok := windowsRelayCapacityProtectedRoot(lease.control, windowsRelayCapacityWitnessRoot)
	if !ok {
		return nil, errWindowsRelayCapacityPolicyJournal
	}
	for _, path := range []string{root, filepath.Join(lease.control, windowsRelayCapacityPolicyKey),
		filepath.Join(lease.control, windowsRelayCapacityPolicyFile),
		filepath.Join(lease.control, windowsRelayCapacityHeadFile),
		filepath.Join(lease.control, windowsRelayCapacityAnchorFile)} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return nil, errWindowsRelayCapacityPolicyJournal
		}
	}
	if err := windowsRelayCapacityCreateRoot(root, owner); err != nil {
		return nil, errWindowsRelayCapacityPolicyJournal
	}
	// Root creation is the irreversible marker. Failures after this point
	// require recovery, never a fresh key or an automatic empty store.
	if err := windowsRelayCapacityFlushControl(lease); err != nil {
		return nil, errWindowsRelayCapacityPolicyJournal
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, errWindowsRelayCapacityPolicyJournal
	}
	defer clear(key[:])
	if err := windowsRelayCapacityCreateProtected(filepath.Join(lease.control, windowsRelayCapacityPolicyKey), owner, key[:]); err != nil {
		return nil, errWindowsRelayCapacityPolicyJournal
	}
	for _, kind := range []string{"anchor", "policy", "witness", "head"} {
		path, _ := windowsRelayCapacityJournalPath(lease.control, kind)
		if err := windowsRelayCapacityCreateProtected(path, owner, nil); err != nil {
			return nil, errWindowsRelayCapacityPolicyJournal
		}
	}
	if err := windowsRelayCapacityFlushRoot(root, owner); err != nil {
		return nil, errWindowsRelayCapacityPolicyJournal
	}
	if err := windowsRelayCapacityFlushControl(lease); err != nil {
		return nil, errWindowsRelayCapacityPolicyJournal
	}
	return openWindowsRelayCapacityPolicyJournal(lease.control, owner)
}

func (j *windowsRelayCapacityPolicyJournal) read(kind string) ([][]byte, error) {
	if j == nil || j.key == [32]byte{} {
		return nil, errWindowsRelayCapacityPolicyJournal
	}
	path, err := windowsRelayCapacityJournalPath(j.control, kind)
	if err != nil {
		return nil, err
	}
	raw, err := windowsRelayCapacityReadProtected(path, j.owner, windowsRelayCapacityJournalMaxFile)
	if err != nil {
		return nil, errWindowsRelayCapacityPolicyJournal
	}
	return windowsRelayCapacityJournalScan(j.key, kind, raw)
}

// appendFrame is a storage primitive, not an authority transition. Policy,
// witness and head validation must be done by the later transition layer.
func (j *windowsRelayCapacityPolicyJournal) appendFrame(lease *windowsRelayHostOperationLease,
	kind string, payload []byte) error {
	if j == nil || lease == nil || lease.file == 0 || lease.control != j.control {
		return errWindowsRelayCapacityPolicyJournal
	}
	path, err := windowsRelayCapacityJournalPath(j.control, kind)
	if err != nil {
		return err
	}
	frame, err := windowsRelayCapacityJournalFrame(j.key, kind, payload)
	if err != nil {
		return err
	}
	handle, err := windowsRelayCapacityOpenProtected(path, j.owner, false, true)
	if err != nil {
		return errWindowsRelayCapacityPolicyJournal
	}
	file := os.NewFile(uintptr(handle), path)
	if _, err = file.Seek(0, io.SeekEnd); err == nil {
		var written int
		written, err = file.Write(frame)
		if err == nil && written != len(frame) {
			err = io.ErrShortWrite
		}
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return errors.Join(errWindowsRelayCapacityPolicyJournal, err, closeErr)
	}
	return nil
}
