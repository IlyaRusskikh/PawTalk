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
	"path/filepath"
	"strings"
)

var errWindowsRelayCapacityDenyPolicy = errors.New("Windows Relay deny-policy evidence is unavailable")

const windowsRelayCapacityDenyDomain = "pawtalk-manager-relay-deny-policy-v1"

// Uses the Python RelayDenyPolicy._read/_require_confirmed_anchor format.
// Caller holds operation.lock and has separately verified the current F.
func verifyWindowsRelayCapacityDenyPolicyHeld(lease *windowsRelayHostOperationLease,
	project, relayID, generation string, head windowsRelaySchemaObservation,
	expectedDigest string) error {
	if lease == nil || lease.file == 0 || !windowsRelayLaunchHex(expectedDigest, 64) ||
		!windowsRelayFloorProject.MatchString(project) || !windowsRelayLaunchHex(relayID, 64) ||
		!windowsRelayLaunchHex(generation, 64) {
		return errWindowsRelayCapacityDenyPolicy
	}
	key, err := readWindowsRelayPlanFile(filepath.Join(lease.control, "relay-deny-policy-key-v1"),
		64, windowsRelayFloorControlSecurity)
	if err != nil {
		return errWindowsRelayCapacityDenyPolicy
	}
	marker, err := readWindowsRelayPlanFile(filepath.Join(lease.control, "relay-deny-policy-activated-v1.json"),
		1024, windowsRelayFloorControlSecurity)
	if err != nil {
		return errWindowsRelayCapacityDenyPolicy
	}
	policy, err := readWindowsRelayPlanFile(filepath.Join(lease.control, "relay-deny-policy-v1.json"),
		12_000_000, windowsRelayFloorControlSecurity)
	if err != nil {
		return errWindowsRelayCapacityDenyPolicy
	}
	return verifyWindowsRelayCapacityDenyPolicySnapshot(key, marker, policy,
		project, relayID, generation, head, expectedDigest)
}

// The signed native capability advertises only the digest of a fully checked,
// protected policy. The Server independently compares it to its SQL rows.
func readWindowsRelayCapacityDenyPolicyDigestHeld(lease *windowsRelayHostOperationLease,
	project, relayID, generation string, head windowsRelaySchemaObservation) (string, error) {
	if lease == nil || lease.file == 0 {
		return "", errWindowsRelayCapacityDenyPolicy
	}
	policy, err := readWindowsRelayPlanFile(filepath.Join(lease.control, "relay-deny-policy-v1.json"),
		12_000_000, windowsRelayFloorControlSecurity)
	if err != nil {
		return "", errWindowsRelayCapacityDenyPolicy
	}
	fields, err := windowsRelayPlanJSONObject(policy)
	if err != nil {
		return "", errWindowsRelayCapacityDenyPolicy
	}
	state, err := windowsRelayPlanJSONObject(fields["state"])
	if err != nil {
		return "", errWindowsRelayCapacityDenyPolicy
	}
	var rows any
	decoder := json.NewDecoder(bytes.NewReader(state["rows"]))
	decoder.UseNumber()
	if decoder.Decode(&rows) != nil || decoder.Decode(new(any)) != io.EOF {
		return "", errWindowsRelayCapacityDenyPolicy
	}
	canonical, err := json.Marshal(rows)
	if err != nil {
		return "", errWindowsRelayCapacityDenyPolicy
	}
	digest := sha256.Sum256(canonical)
	value := hex.EncodeToString(digest[:])
	if err := verifyWindowsRelayCapacityDenyPolicyHeld(lease, project, relayID, generation, head, value); err != nil {
		return "", err
	}
	return value, nil
}

func verifyWindowsRelayCapacityDenyPolicySnapshot(rawKey, marker, policy []byte,
	project, relayID, generation string, head windowsRelaySchemaObservation, expectedDigest string) error {
	if len(rawKey) != 64 || len(marker) > 1024 || len(policy) > 12_000_000 ||
		!windowsRelayLaunchHex(string(rawKey), 64) || !windowsRelayLaunchHex(expectedDigest, 64) ||
		rejectDuplicateJSON(marker) != nil || rejectDuplicateJSON(policy) != nil {
		return errWindowsRelayCapacityDenyPolicy
	}
	keyBytes, err := hex.DecodeString(string(rawKey))
	if err != nil || len(keyBytes) != 32 {
		return errWindowsRelayCapacityDenyPolicy
	}
	var key [32]byte
	copy(key[:], keyBytes)
	defer clear(key[:])
	if key == [32]byte{} {
		return errWindowsRelayCapacityDenyPolicy
	}
	activation := map[string]any{"schema": 1, "project": project, "relayId": relayID}
	activationJSON, _ := json.Marshal(activation)
	activationMAC, err := windowsRelayHostFrameMAC(key, windowsRelayCapacityDenyDomain+"-activation",
		[]string{string(activationJSON)})
	if err != nil {
		return errWindowsRelayCapacityDenyPolicy
	}
	markerExpected, _ := json.Marshal(map[string]any{"state": activation, "mac": hex.EncodeToString(activationMAC)})
	markerExpected = append(markerExpected, '\n')
	if !hmac.Equal(marker, markerExpected) {
		return errWindowsRelayCapacityDenyPolicy
	}
	fields, err := windowsRelayPlanJSONObject(policy)
	if err != nil || len(fields) != 2 {
		return errWindowsRelayCapacityDenyPolicy
	}
	var providedMAC string
	if !windowsRelayPlanString(fields["mac"], &providedMAC) || !windowsRelayLaunchHex(providedMAC, 64) {
		return errWindowsRelayCapacityDenyPolicy
	}
	stateFields, err := windowsRelayPlanJSONObject(fields["state"])
	if err != nil || len(stateFields) != 7 || !bytes.Equal(stateFields["schema"], []byte("1")) ||
		!bytes.Equal(stateFields["pending"], []byte("null")) {
		return errWindowsRelayCapacityDenyPolicy
	}
	var value string
	for name, expected := range map[string]string{"project": project, "relayId": relayID, "generation": generation} {
		if !windowsRelayPlanString(stateFields[name], &value) || value != expected {
			return errWindowsRelayCapacityDenyPolicy
		}
	}
	headFields, err := windowsRelayPlanJSONObject(stateFields["head"])
	if err != nil || len(headFields) != 3 || !bytes.Equal(headFields["revision"], []byte(head.revision)) ||
		!windowsRelayPlanString(headFields["operation"], &value) || value != head.operation ||
		!windowsRelayPlanString(headFields["digest"], &value) || value != head.digest {
		return errWindowsRelayCapacityDenyPolicy
	}
	var rows [][]json.RawMessage
	if json.Unmarshal(stateFields["rows"], &rows) != nil || len(rows) > 100_000 {
		return errWindowsRelayCapacityDenyPolicy
	}
	previous := ""
	for _, row := range rows {
		if len(row) != 4 || !windowsRelayPlanString(row[0], &value) ||
			!windowsRelayLaunchHex(value, 64) || value <= previous {
			return errWindowsRelayCapacityDenyPolicy
		}
		previous = value
		if !bytes.Equal(row[1], []byte("true")) && !bytes.Equal(row[1], []byte("false")) {
			return errWindowsRelayCapacityDenyPolicy
		}
		for _, number := range row[2:] {
			if !validWindowsRelayCapacityDecimal(string(number)) {
				return errWindowsRelayCapacityDenyPolicy
			}
		}
	}
	var state any
	decoder := json.NewDecoder(bytes.NewReader(fields["state"]))
	decoder.UseNumber()
	if decoder.Decode(&state) != nil || decoder.Decode(new(any)) != io.EOF {
		return errWindowsRelayCapacityDenyPolicy
	}
	canonicalState, err := json.Marshal(state)
	if err != nil {
		return errWindowsRelayCapacityDenyPolicy
	}
	mac, err := windowsRelayHostFrameMAC(key, windowsRelayCapacityDenyDomain, []string{string(canonicalState)})
	if err != nil || !hmac.Equal([]byte(providedMAC), []byte(hex.EncodeToString(mac))) {
		return errWindowsRelayCapacityDenyPolicy
	}
	canonicalEnvelope, _ := json.Marshal(map[string]any{"mac": providedMAC, "state": state})
	canonicalEnvelope = append(canonicalEnvelope, '\n')
	if !bytes.Equal(policy, canonicalEnvelope) {
		return errWindowsRelayCapacityDenyPolicy
	}
	var rowValues any
	decoder = json.NewDecoder(strings.NewReader(string(stateFields["rows"])))
	decoder.UseNumber()
	if decoder.Decode(&rowValues) != nil || decoder.Decode(new(any)) != io.EOF {
		return errWindowsRelayCapacityDenyPolicy
	}
	canonicalRows, _ := json.Marshal(rowValues)
	digest := sha256.Sum256(canonicalRows)
	if hex.EncodeToString(digest[:]) != expectedDigest {
		return errWindowsRelayCapacityDenyPolicy
	}
	return nil
}
