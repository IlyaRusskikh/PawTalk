package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
)

// EAR-23 capacity records are an isolated format prerequisite. They are never
// used as a Relay authorization until the Host witness and Server projection
// have independently passed their startup and runtime qualification gates.
var errRelayCapacityRecord = errors.New("unqualified Relay capacity record")

const relayCapacityRecordLimit = 8192
const relayCapacityZeroDigest = "0000000000000000000000000000000000000000000000000000000000000000"

var relayCapacityLimitFields = []string{"maxProfiles", "maxConnections", "maxAttachmentBytes", "maxQueuedBytes", "messageTTLMs"}
var relayCapacityPolicyFields = []string{"schemaVersion", "hostAuthorityID", "authorityEpoch", "authorityAnchor", "relayID", "relayGeneration", "capacityRevision", "previousHeadDigest", "operationID", "minimumRelayCapacityProtocol", "limits", "policyDigest", "policyMAC"}
var relayCapacityHeadFields = []string{"schemaVersion", "hostAuthorityID", "authorityEpoch", "authorityAnchor", "relayID", "relayGeneration", "capacityRevision", "policyDigest", "previousHeadDigest", "operationID", "minimumRelayCapacityProtocol", "headMAC"}
var relayCapacityWitnessFields = []string{"schemaVersion", "hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration", "highestCapacityRevision", "policyDigest", "capacityHeadDigest", "previousWitnessDigest", "operationID", "minimumRelayCapacityProtocol", "witnessMAC"}

func relayCapacityStringsOnly(value any) bool {
	switch node := value.(type) {
	case string:
		return true
	case map[string]any:
		for _, child := range node {
			if !relayCapacityStringsOnly(child) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func decodeRelayCapacityRecord(raw []byte) (map[string]any, error) {
	if len(raw) == 0 || len(raw) > relayCapacityRecordLimit {
		return nil, errRelayCapacityRecord
	}
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return nil, errRelayCapacityRecord
	}
	record, ok := value.(map[string]any)
	if !ok || !relayCapacityStringsOnly(record) {
		return nil, errRelayCapacityRecord
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(raw, canonical) {
		// Re-encoding rejects duplicate, reordered, unknown-case and padded JSON.
		return nil, errRelayCapacityRecord
	}
	return record, nil
}

func relayCapacityFields(record map[string]any, fields []string) bool {
	if len(record) != len(fields) {
		return false
	}
	for _, field := range fields {
		if _, present := record[field]; !present {
			return false
		}
	}
	return true
}

func relayCapacityString(record map[string]any, field string) string {
	value, _ := record[field].(string)
	return value
}

func relayCapacityDecimal(value string, positive bool) bool {
	if value == "" || len(value) > 16 || len(value) > 1 && value[0] == '0' {
		return false
	}
	for _, digit := range value {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	return err == nil && parsed <= relayHostSafeInteger && (!positive || parsed > 0)
}

func relayCapacityHex(value string, zeroAllowed bool) bool {
	return validHexID(value, 64) && (zeroAllowed || value != relayCapacityZeroDigest)
}

func relayCapacityPayload(record map[string]any, excluded ...string) ([]byte, error) {
	copy := make(map[string]any, len(record))
	for field, value := range record {
		copy[field] = value
	}
	for _, field := range excluded {
		delete(copy, field)
	}
	return json.Marshal(copy)
}

func relayCapacityFrame(domain string, payload []byte) []byte {
	frame := make([]byte, 0, 8+len(domain)+len(payload))
	frame = binary.BigEndian.AppendUint32(frame, uint32(len(domain)))
	frame = append(frame, domain...)
	frame = binary.BigEndian.AppendUint32(frame, uint32(len(payload)))
	return append(frame, payload...)
}

func relayCapacityDigest(domain string, payload []byte) string {
	sum := sha256.Sum256(relayCapacityFrame(domain, payload))
	return hex.EncodeToString(sum[:])
}

func relayCapacityMAC(key [32]byte, domain string, payload []byte) []byte {
	mac := hmac.New(sha256.New, key[:])
	mac.Write(relayCapacityFrame(domain, payload))
	return mac.Sum(nil)
}

func relayCapacityValidMAC(value string, key [32]byte, domain string, payload []byte) bool {
	if key == [32]byte{} || !relayCapacityHex(value, false) {
		return false
	}
	actual, err := hex.DecodeString(value)
	return err == nil && hmac.Equal(actual, relayCapacityMAC(key, domain, payload))
}

func verifyRelayCapacityPolicy(policy map[string]any, key [32]byte) error {
	if !relayCapacityFields(policy, relayCapacityPolicyFields) || relayCapacityString(policy, "schemaVersion") != "1" {
		return errRelayCapacityRecord
	}
	for _, field := range []string{"hostAuthorityID", "authorityEpoch", "authorityAnchor", "relayID", "relayGeneration", "operationID"} {
		if !relayCapacityHex(relayCapacityString(policy, field), false) {
			return errRelayCapacityRecord
		}
	}
	if !relayCapacityHex(relayCapacityString(policy, "previousHeadDigest"), true) ||
		!relayCapacityDecimal(relayCapacityString(policy, "capacityRevision"), true) ||
		!relayCapacityDecimal(relayCapacityString(policy, "minimumRelayCapacityProtocol"), true) {
		return errRelayCapacityRecord
	}
	limits, ok := policy["limits"].(map[string]any)
	if !ok || !relayCapacityFields(limits, relayCapacityLimitFields) {
		return errRelayCapacityRecord
	}
	for _, field := range relayCapacityLimitFields {
		if !relayCapacityDecimal(relayCapacityString(limits, field), true) {
			return errRelayCapacityRecord
		}
	}
	payload, err := relayCapacityPayload(policy, "policyDigest", "policyMAC")
	const domain = "pawtalk/relay-capacity/policy/v1"
	if err != nil || relayCapacityString(policy, "policyDigest") != relayCapacityDigest(domain, payload) ||
		!relayCapacityValidMAC(relayCapacityString(policy, "policyMAC"), key, domain, payload) {
		return errRelayCapacityRecord
	}
	return nil
}

func verifyRelayCapacityHead(head, policy map[string]any, key [32]byte) (string, error) {
	if verifyRelayCapacityPolicy(policy, key) != nil || !relayCapacityFields(head, relayCapacityHeadFields) ||
		relayCapacityString(head, "schemaVersion") != "1" {
		return "", errRelayCapacityRecord
	}
	for _, field := range []string{"hostAuthorityID", "authorityEpoch", "authorityAnchor", "relayID", "relayGeneration", "operationID", "policyDigest"} {
		if !relayCapacityHex(relayCapacityString(head, field), false) {
			return "", errRelayCapacityRecord
		}
	}
	if !relayCapacityHex(relayCapacityString(head, "previousHeadDigest"), true) ||
		!relayCapacityDecimal(relayCapacityString(head, "capacityRevision"), true) ||
		!relayCapacityDecimal(relayCapacityString(head, "minimumRelayCapacityProtocol"), true) {
		return "", errRelayCapacityRecord
	}
	for _, field := range relayCapacityPolicyFields {
		if field != "limits" && field != "policyMAC" && relayCapacityString(head, field) != relayCapacityString(policy, field) {
			return "", errRelayCapacityRecord
		}
	}
	payload, err := relayCapacityPayload(head, "headMAC")
	const domain = "pawtalk/relay-capacity/head/v1"
	if err != nil || !relayCapacityValidMAC(relayCapacityString(head, "headMAC"), key, domain, payload) {
		return "", errRelayCapacityRecord
	}
	return relayCapacityDigest(domain, payload), nil
}

func verifyRelayCapacityWitness(witness, head, policy map[string]any, key [32]byte) error {
	headDigest, err := verifyRelayCapacityHead(head, policy, key)
	if err != nil || !relayCapacityFields(witness, relayCapacityWitnessFields) ||
		relayCapacityString(witness, "schemaVersion") != "1" {
		return errRelayCapacityRecord
	}
	for _, field := range []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration", "operationID", "policyDigest", "capacityHeadDigest"} {
		if !relayCapacityHex(relayCapacityString(witness, field), false) {
			return errRelayCapacityRecord
		}
	}
	if !relayCapacityHex(relayCapacityString(witness, "previousWitnessDigest"), true) ||
		!relayCapacityDecimal(relayCapacityString(witness, "highestCapacityRevision"), true) ||
		!relayCapacityDecimal(relayCapacityString(witness, "minimumRelayCapacityProtocol"), true) ||
		relayCapacityString(witness, "capacityHeadDigest") != headDigest ||
		relayCapacityString(witness, "highestCapacityRevision") != relayCapacityString(policy, "capacityRevision") {
		return errRelayCapacityRecord
	}
	for _, field := range []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration", "operationID", "policyDigest", "minimumRelayCapacityProtocol"} {
		if relayCapacityString(witness, field) != relayCapacityString(policy, field) {
			return errRelayCapacityRecord
		}
	}
	payload, err := relayCapacityPayload(witness, "witnessMAC")
	if err != nil || !relayCapacityValidMAC(relayCapacityString(witness, "witnessMAC"), key,
		"pawtalk/relay-capacity/witness/v1", payload) {
		return errRelayCapacityRecord
	}
	return nil
}
