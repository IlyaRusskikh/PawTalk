//go:build windows

package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/windows"
)

type windowsRelayDenyPolicyDocument struct {
	key   [32]byte
	state map[string]any
	rows  []any
}

func readWindowsRelayDenyPolicyDocument(lease *windowsRelayHostOperationLease,
	project, relayID, generation string) (windowsRelayDenyPolicyDocument, error) {
	if lease == nil || lease.file == 0 {
		return windowsRelayDenyPolicyDocument{}, errWindowsRelayCapacityDenyPolicy
	}
	keyRaw, err := readWindowsRelayPlanFileWithControlShare(filepath.Join(lease.control, "relay-deny-policy-key-v1"),
		64, windowsRelayFloorControlSecurity, true)
	if err != nil {
		return windowsRelayDenyPolicyDocument{}, errWindowsRelayCapacityDenyPolicy
	}
	marker, err := readWindowsRelayPlanFileWithControlShare(filepath.Join(lease.control, "relay-deny-policy-activated-v1.json"),
		1024, windowsRelayFloorControlSecurity, true)
	if err != nil {
		return windowsRelayDenyPolicyDocument{}, errWindowsRelayCapacityDenyPolicy
	}
	raw, err := readWindowsRelayPlanFileWithControlShare(filepath.Join(lease.control, "relay-deny-policy-v1.json"),
		12_000_000, windowsRelayFloorControlSecurity, true)
	if err != nil {
		return windowsRelayDenyPolicyDocument{}, errWindowsRelayCapacityDenyPolicy
	}
	return decodeWindowsRelayDenyPolicyDocument(keyRaw, marker, raw, project, relayID, generation)
}

func decodeWindowsRelayDenyPolicyDocument(keyRaw, marker, raw []byte,
	project, relayID, generation string) (_ windowsRelayDenyPolicyDocument, err error) {
	var denied windowsRelayDenyPolicyDocument
	if !windowsRelayLaunchHex(string(keyRaw), 64) || len(marker) > 1024 || len(raw) > 12_000_000 {
		return denied, errWindowsRelayCapacityDenyPolicy
	}
	keyBytes, err := hex.DecodeString(string(keyRaw))
	if err != nil || len(keyBytes) != 32 {
		return denied, errWindowsRelayCapacityDenyPolicy
	}
	copy(denied.key[:], keyBytes)
	if denied.key == [32]byte{} {
		return denied, errWindowsRelayCapacityDenyPolicy
	}
	defer func() {
		if err != nil {
			clear(denied.key[:])
		}
	}()
	activation := map[string]any{"schema": 1, "project": project, "relayId": relayID}
	activationRaw, _ := json.Marshal(activation)
	activationMAC, err := windowsRelayHostFrameMAC(denied.key, windowsRelayCapacityDenyDomain+"-activation",
		[]string{string(activationRaw)})
	if err != nil {
		return denied, errWindowsRelayCapacityDenyPolicy
	}
	wantMarker, _ := json.Marshal(map[string]any{"state": activation, "mac": hex.EncodeToString(activationMAC)})
	wantMarker = append(wantMarker, '\n')
	if !hmac.Equal(marker, wantMarker) {
		return denied, errWindowsRelayCapacityDenyPolicy
	}
	if rejectDuplicateJSON(raw) != nil {
		return denied, errWindowsRelayCapacityDenyPolicy
	}
	var envelope map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&envelope) != nil || decoder.Decode(new(any)) != io.EOF || len(envelope) != 2 {
		return denied, errWindowsRelayCapacityDenyPolicy
	}
	state, ok := envelope["state"].(map[string]any)
	if !ok || len(state) != 7 || state["schema"] != json.Number("1") ||
		state["project"] != project || state["relayId"] != relayID || state["generation"] != generation {
		return denied, errWindowsRelayCapacityDenyPolicy
	}
	macText, ok := envelope["mac"].(string)
	if !ok || !windowsRelayLaunchHex(macText, 64) {
		return denied, errWindowsRelayCapacityDenyPolicy
	}
	stateRaw, marshalErr := json.Marshal(state)
	mac, macErr := windowsRelayHostFrameMAC(denied.key, windowsRelayCapacityDenyDomain, []string{string(stateRaw)})
	canonical, canonicalErr := json.Marshal(map[string]any{"state": state, "mac": macText})
	canonical = append(canonical, '\n')
	if marshalErr != nil || macErr != nil || canonicalErr != nil ||
		!hmac.Equal([]byte(macText), []byte(hex.EncodeToString(mac))) || !bytes.Equal(raw, canonical) {
		return denied, errWindowsRelayCapacityDenyPolicy
	}
	rows, ok := state["rows"].([]any)
	if !ok || len(rows) > 100_000 {
		return denied, errWindowsRelayCapacityDenyPolicy
	}
	previous := ""
	for _, value := range rows {
		row, ok := value.([]any)
		if !ok || len(row) != 4 {
			return denied, errWindowsRelayCapacityDenyPolicy
		}
		id, ok := row[0].(string)
		if !ok || !windowsRelayLaunchHex(id, 64) || id <= previous {
			return denied, errWindowsRelayCapacityDenyPolicy
		}
		previous = id
		if _, ok := row[1].(bool); !ok {
			return denied, errWindowsRelayCapacityDenyPolicy
		}
		for _, number := range row[2:] {
			if parsed, ok := number.(json.Number); !ok || !validWindowsRelayCapacityDecimal(string(parsed)) {
				return denied, errWindowsRelayCapacityDenyPolicy
			}
		}
	}
	denied.state, denied.rows = state, rows
	return denied, nil
}

func windowsRelayDenyPolicyHead(value any) (windowsRelayDenyTransitionHead, bool) {
	object, ok := value.(map[string]any)
	if !ok || len(object) != 3 {
		return windowsRelayDenyTransitionHead{}, false
	}
	revision, ok := object["revision"].(json.Number)
	if !ok {
		return windowsRelayDenyTransitionHead{}, false
	}
	n, err := strconv.ParseUint(string(revision), 10, 64)
	operation, okOperation := object["operation"].(string)
	digest, okDigest := object["digest"].(string)
	head := windowsRelayDenyTransitionHead{Revision: n, Operation: operation, Digest: digest}
	return head, err == nil && okOperation && okDigest && head.valid()
}

func windowsRelayDenyPolicyHeadMap(head windowsRelayDenyTransitionHead) map[string]any {
	return map[string]any{"revision": head.Revision, "operation": head.Operation, "digest": head.Digest}
}

func (document *windowsRelayDenyPolicyDocument) projectedRows(change *windowsRelayDenyTransitionChange) ([]any, string, error) {
	if document == nil {
		return nil, "", errWindowsRelayCapacityDenyPolicy
	}
	rows := append(make([]any, 0, len(document.rows)), document.rows...)
	if change != nil {
		index := 0
		for index < len(rows) && rows[index].([]any)[0].(string) < change.ProfileID {
			index++
		}
		var prior []any
		if index < len(rows) && rows[index].([]any)[0] == change.ProfileID {
			prior = rows[index].([]any)
		}
		if prior == nil {
			if change.ExpectedRevision != 0 || len(rows) >= 100_000 {
				return nil, "", errWindowsRelayCapacityDenyPolicy
			}
		} else {
			revision, _ := strconv.ParseUint(string(prior[2].(json.Number)), 10, 64)
			changed, _ := strconv.ParseUint(string(prior[3].(json.Number)), 10, 64)
			if revision != change.ExpectedRevision || change.ChangedAtMS < changed || prior[1] == change.Banned {
				return nil, "", errWindowsRelayCapacityDenyPolicy
			}
		}
		updated := []any{change.ProfileID, change.Banned, change.ExpectedRevision + 1, change.ChangedAtMS}
		if prior == nil {
			rows = append(rows, nil)
			copy(rows[index+1:], rows[index:])
		}
		rows[index] = updated
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		return nil, "", errWindowsRelayCapacityDenyPolicy
	}
	digest := sha256.Sum256(raw)
	return rows, hex.EncodeToString(digest[:]), nil
}

func (document *windowsRelayDenyPolicyDocument) encode() ([]byte, error) {
	stateRaw, err := json.Marshal(document.state)
	if err != nil {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	mac, err := windowsRelayHostFrameMAC(document.key, windowsRelayCapacityDenyDomain, []string{string(stateRaw)})
	if err != nil {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	raw, err := json.Marshal(map[string]any{"state": document.state, "mac": hex.EncodeToString(mac)})
	raw = append(raw, '\n')
	if err != nil || len(raw) > 12_000_000 {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	return raw, nil
}

func (document *windowsRelayDenyPolicyDocument) save(lease *windowsRelayHostOperationLease,
	owner *windows.SID) error {
	if lease == nil || lease.file == 0 || owner == nil || !owner.IsValid() {
		return errWindowsRelayCapacityDenyPolicy
	}
	raw, err := document.encode()
	if err != nil {
		return err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return errWindowsRelayCapacityDenyPolicy
	}
	path := filepath.Join(lease.control, "relay-deny-policy-v1.json")
	temp := filepath.Join(lease.control, ".relay-deny-policy-"+hex.EncodeToString(nonce[:])+".tmp")
	if writeWindowsRelayDenyPolicyTemporary(temp, raw) != nil {
		return errWindowsRelayCapacityDenyPolicy
	}
	defer os.Remove(temp)
	if windowsRelayCapacityFlushControl(lease) != nil ||
		windows.MoveFileEx(wide(temp), wide(path), windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH) != nil ||
		windowsRelayCapacityFlushControl(lease) != nil {
		return errWindowsRelayCapacityDenyPolicy
	}
	actual, err := readWindowsRelayPlanFileWithControlShare(path, 12_000_000, windowsRelayFloorControlSecurity, true)
	if err != nil || !hmac.Equal(actual, raw) {
		return errWindowsRelayCapacityDenyPolicy
	}
	return nil
}

// The policy lives in the Manager control tree, whose protected DACL gives
// LocalService read-only access. An owner-only capacity-file DACL would make
// the committed policy unreadable to the next ordinary Server process.
func writeWindowsRelayDenyPolicyTemporary(path string, raw []byte) error {
	security, err := windowsRelayFloorProtectedSecurity()
	if err != nil {
		return errWindowsRelayCapacityDenyPolicy
	}
	handle, err := windows.CreateFile(wide(path), windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL,
		0, security, windows.CREATE_NEW, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_WRITE_THROUGH, 0)
	if err != nil {
		return errWindowsRelayCapacityDenyPolicy
	}
	if _, exact := windowsRelayFinalLaunchPath(handle, path, false); !exact ||
		!windowsRelayFloorControlSecurity(handle) {
		_ = windows.CloseHandle(handle)
		return errWindowsRelayCapacityDenyPolicy
	}
	if _, err := windowsRelayRetirementObject(handle, false); err != nil {
		_ = windows.CloseHandle(handle)
		return errWindowsRelayCapacityDenyPolicy
	}
	file := os.NewFile(uintptr(handle), path)
	n, writeErr := file.Write(raw)
	if writeErr == nil && n == len(raw) {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil || n != len(raw) {
		return errWindowsRelayCapacityDenyPolicy
	}
	return nil
}
