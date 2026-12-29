//go:build windows

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
)

var errWindowsRelayCapacityPolicyRecord = errors.New("Windows Relay capacity authority record is unavailable")

const windowsRelayCapacityZeroDigest = "0000000000000000000000000000000000000000000000000000000000000000"
const windowsRelayCapacityMaxInteger = uint64(1<<53 - 1)

var windowsRelayCapacityLimitFields = []string{"maxProfiles", "maxConnections", "maxAttachmentBytes", "maxQueuedBytes", "messageTTLMs"}
var windowsRelayCapacityPolicyFields = []string{"schemaVersion", "hostAuthorityID", "authorityEpoch", "authorityAnchor", "relayID", "relayGeneration", "capacityRevision", "previousHeadDigest", "operationID", "minimumRelayCapacityProtocol", "limits", "policyDigest", "policyMAC"}
var windowsRelayCapacityHeadFields = []string{"schemaVersion", "hostAuthorityID", "authorityEpoch", "authorityAnchor", "relayID", "relayGeneration", "capacityRevision", "policyDigest", "previousHeadDigest", "operationID", "minimumRelayCapacityProtocol", "headMAC"}
var windowsRelayCapacityWitnessFields = []string{"schemaVersion", "hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration", "highestCapacityRevision", "policyDigest", "capacityHeadDigest", "previousWitnessDigest", "operationID", "minimumRelayCapacityProtocol", "witnessMAC"}

func windowsRelayCapacityExactFields(record map[string]any, fields []string) bool {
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

func windowsRelayCapacityRecordString(record map[string]any, name string) string {
	value, _ := record[name].(string)
	return value
}

func windowsRelayCapacityRecordHex(value string, allowZero bool) bool {
	return windowsRelayLaunchHex(value, 64) && (allowZero || value != windowsRelayCapacityZeroDigest)
}

func windowsRelayCapacityRecordDecimal(value string, positive bool) (uint64, bool) {
	if value == "" || len(value) > 16 || len(value) > 1 && value[0] == '0' {
		return 0, false
	}
	for _, digit := range value {
		if digit < '0' || digit > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(value, 10, 64)
	return n, err == nil && n <= windowsRelayCapacityMaxInteger && (!positive || n != 0)
}

func windowsRelayCapacityRecordPayload(record map[string]any, excluded ...string) ([]byte, error) {
	copy := make(map[string]any, len(record))
	for key, value := range record {
		copy[key] = value
	}
	for _, key := range excluded {
		delete(copy, key)
	}
	return json.Marshal(copy)
}

func windowsRelayCapacityRecordFrame(domain string, payload []byte) []byte {
	frame := make([]byte, 0, 8+len(domain)+len(payload))
	frame = binary.BigEndian.AppendUint32(frame, uint32(len(domain)))
	frame = append(frame, domain...)
	frame = binary.BigEndian.AppendUint32(frame, uint32(len(payload)))
	return append(frame, payload...)
}

func windowsRelayCapacityRecordDigest(domain string, payload []byte) string {
	sum := sha256.Sum256(windowsRelayCapacityRecordFrame(domain, payload))
	return hex.EncodeToString(sum[:])
}

func windowsRelayCapacityRecordMAC(key [32]byte, domain string, payload []byte) string {
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write(windowsRelayCapacityRecordFrame(domain, payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func windowsRelayCapacityRecordAuth(value string, key [32]byte, domain string, payload []byte) bool {
	if key == [32]byte{} || !windowsRelayCapacityRecordHex(value, false) {
		return false
	}
	actual, err := hex.DecodeString(value)
	want, _ := hex.DecodeString(windowsRelayCapacityRecordMAC(key, domain, payload))
	return err == nil && hmac.Equal(actual, want)
}

func windowsRelayCapacityDecodeRecord(raw []byte) (map[string]any, error) {
	if !windowsRelayCapacityJournalCanonical(raw) {
		return nil, errWindowsRelayCapacityPolicyRecord
	}
	var record map[string]any
	if json.Unmarshal(raw, &record) != nil {
		return nil, errWindowsRelayCapacityPolicyRecord
	}
	return record, nil
}

func windowsRelayCapacityRecordDomain(kind, version string) (string, bool) {
	if version == "1" || version == "2" {
		return "pawtalk/relay-capacity/" + kind + "/v" + version, true
	}
	return "", false
}

func windowsRelayCapacityVerifyLimits(record map[string]any) (map[string]uint64, error) {
	if !windowsRelayCapacityExactFields(record, windowsRelayCapacityLimitFields) {
		return nil, errWindowsRelayCapacityPolicyRecord
	}
	result := make(map[string]uint64, len(windowsRelayCapacityLimitFields))
	for _, name := range windowsRelayCapacityLimitFields {
		value, ok := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(record, name), true)
		if !ok {
			return nil, errWindowsRelayCapacityPolicyRecord
		}
		result[name] = value
	}
	return result, nil
}

func windowsRelayCapacityMakePolicy(identity windowsRelayCapacityIdentityRecord, relayID, generation,
	fHead, revision, predecessor, operation string, limits map[string]any, plan map[string]any,
	key [32]byte) (map[string]any, error) {
	version := "1"
	if plan != nil {
		version = "2"
	}
	policy := map[string]any{"schemaVersion": version, "hostAuthorityID": identity.HostAuthorityID,
		"authorityEpoch": identity.AuthorityEpoch, "authorityAnchor": fHead,
		"relayID": relayID, "relayGeneration": generation, "capacityRevision": revision,
		"previousHeadDigest": predecessor, "operationID": operation,
		"minimumRelayCapacityProtocol": version, "limits": limits}
	if plan != nil {
		planRaw, err := json.Marshal(plan)
		if err != nil {
			return nil, errWindowsRelayCapacityPolicyRecord
		}
		policy["operatorPlan"] = plan
		policy["operatorPlanDigest"] = windowsRelayCapacityRecordDigest(windowsRelayCapacityOperatorPlanDomain(plan), planRaw)
	}
	payload, err := json.Marshal(policy)
	if err != nil {
		return nil, errWindowsRelayCapacityPolicyRecord
	}
	domain, _ := windowsRelayCapacityRecordDomain("policy", version)
	policy["policyDigest"] = windowsRelayCapacityRecordDigest(domain, payload)
	policy["policyMAC"] = windowsRelayCapacityRecordMAC(key, domain, payload)
	if windowsRelayCapacityVerifyPolicy(policy, key) != nil {
		return nil, errWindowsRelayCapacityPolicyRecord
	}
	return policy, nil
}

func windowsRelayCapacityVerifyPolicy(record map[string]any, key [32]byte) error {
	version := windowsRelayCapacityRecordString(record, "schemaVersion")
	domain, supported := windowsRelayCapacityRecordDomain("policy", version)
	fields := windowsRelayCapacityPolicyFields
	if version == "2" {
		fields = append(append([]string{}, fields...), "operatorPlan", "operatorPlanDigest")
	}
	if !supported || !windowsRelayCapacityExactFields(record, fields) ||
		windowsRelayCapacityRecordString(record, "minimumRelayCapacityProtocol") != version {
		return errWindowsRelayCapacityPolicyRecord
	}
	for _, name := range []string{"hostAuthorityID", "authorityEpoch", "authorityAnchor", "relayID", "relayGeneration", "operationID"} {
		if !windowsRelayCapacityRecordHex(windowsRelayCapacityRecordString(record, name), false) {
			return errWindowsRelayCapacityPolicyRecord
		}
	}
	if !windowsRelayCapacityRecordHex(windowsRelayCapacityRecordString(record, "previousHeadDigest"), true) {
		return errWindowsRelayCapacityPolicyRecord
	}
	for _, name := range []string{"capacityRevision", "minimumRelayCapacityProtocol"} {
		if _, ok := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(record, name), true); !ok {
			return errWindowsRelayCapacityPolicyRecord
		}
	}
	limits, ok := record["limits"].(map[string]any)
	if !ok {
		return errWindowsRelayCapacityPolicyRecord
	}
	validated, err := windowsRelayCapacityVerifyLimits(limits)
	if err != nil {
		return err
	}
	if version == "2" {
		plan, ok := record["operatorPlan"].(map[string]any)
		if !ok || windowsRelayCapacityValidateOperatorPlan(plan, validated) != nil {
			return errWindowsRelayCapacityPolicyRecord
		}
		planRaw, _ := json.Marshal(plan)
		want := windowsRelayCapacityRecordDigest(windowsRelayCapacityOperatorPlanDomain(plan), planRaw)
		provided := windowsRelayCapacityRecordString(record, "operatorPlanDigest")
		if !windowsRelayCapacityRecordHex(provided, false) || !hmac.Equal([]byte(provided), []byte(want)) {
			return errWindowsRelayCapacityPolicyRecord
		}
	}
	payload, err := windowsRelayCapacityRecordPayload(record, "policyDigest", "policyMAC")
	if err != nil || len(payload) > windowsRelayCapacityJournalMaxRecord ||
		!hmac.Equal([]byte(windowsRelayCapacityRecordString(record, "policyDigest")),
			[]byte(windowsRelayCapacityRecordDigest(domain, payload))) ||
		!windowsRelayCapacityRecordAuth(windowsRelayCapacityRecordString(record, "policyMAC"), key, domain, payload) {
		return errWindowsRelayCapacityPolicyRecord
	}
	return nil
}

func windowsRelayCapacityVerifyHead(head, policy map[string]any, key [32]byte) (string, error) {
	if windowsRelayCapacityVerifyPolicy(policy, key) != nil || !windowsRelayCapacityExactFields(head, windowsRelayCapacityHeadFields) ||
		windowsRelayCapacityRecordString(head, "schemaVersion") != windowsRelayCapacityRecordString(policy, "schemaVersion") {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	for _, field := range windowsRelayCapacityPolicyFields {
		if field != "limits" && field != "policyMAC" &&
			windowsRelayCapacityRecordString(head, field) != windowsRelayCapacityRecordString(policy, field) {
			return "", errWindowsRelayCapacityPolicyRecord
		}
	}
	version := windowsRelayCapacityRecordString(head, "schemaVersion")
	domain, _ := windowsRelayCapacityRecordDomain("head", version)
	payload, err := windowsRelayCapacityRecordPayload(head, "headMAC")
	if err != nil || !windowsRelayCapacityRecordAuth(windowsRelayCapacityRecordString(head, "headMAC"), key, domain, payload) {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	return windowsRelayCapacityRecordDigest(domain, payload), nil
}

func windowsRelayCapacityVerifyWitness(witness, head, policy map[string]any, key [32]byte) (string, error) {
	headDigest, err := windowsRelayCapacityVerifyHead(head, policy, key)
	if err != nil || !windowsRelayCapacityExactFields(witness, windowsRelayCapacityWitnessFields) ||
		windowsRelayCapacityRecordString(witness, "schemaVersion") != windowsRelayCapacityRecordString(policy, "schemaVersion") ||
		windowsRelayCapacityRecordString(witness, "capacityHeadDigest") != headDigest ||
		windowsRelayCapacityRecordString(witness, "highestCapacityRevision") != windowsRelayCapacityRecordString(policy, "capacityRevision") ||
		!windowsRelayCapacityRecordHex(windowsRelayCapacityRecordString(witness, "previousWitnessDigest"), true) {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	for _, field := range []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration", "operationID", "policyDigest", "minimumRelayCapacityProtocol"} {
		if windowsRelayCapacityRecordString(witness, field) != windowsRelayCapacityRecordString(policy, field) {
			return "", errWindowsRelayCapacityPolicyRecord
		}
	}
	version := windowsRelayCapacityRecordString(witness, "schemaVersion")
	domain, _ := windowsRelayCapacityRecordDomain("witness", version)
	payload, err := windowsRelayCapacityRecordPayload(witness, "witnessMAC")
	if err != nil || !windowsRelayCapacityRecordAuth(windowsRelayCapacityRecordString(witness, "witnessMAC"), key, domain, payload) {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	return windowsRelayCapacityRecordDigest(domain, payload), nil
}

func windowsRelayCapacityMakeHead(policy map[string]any, key [32]byte) (map[string]any, error) {
	if windowsRelayCapacityVerifyPolicy(policy, key) != nil {
		return nil, errWindowsRelayCapacityPolicyRecord
	}
	head := make(map[string]any, len(windowsRelayCapacityHeadFields))
	for _, field := range windowsRelayCapacityPolicyFields {
		if field != "limits" && field != "policyMAC" {
			head[field] = policy[field]
		}
	}
	version := windowsRelayCapacityRecordString(policy, "schemaVersion")
	domain, _ := windowsRelayCapacityRecordDomain("head", version)
	payload, _ := json.Marshal(head)
	head["headMAC"] = windowsRelayCapacityRecordMAC(key, domain, payload)
	return head, nil
}

func windowsRelayCapacityMakeWitness(policy, head map[string]any, previous string,
	key [32]byte) (map[string]any, error) {
	headDigest, err := windowsRelayCapacityVerifyHead(head, policy, key)
	if err != nil || !windowsRelayCapacityRecordHex(previous, true) {
		return nil, errWindowsRelayCapacityPolicyRecord
	}
	witness := map[string]any{"schemaVersion": policy["schemaVersion"],
		"hostAuthorityID": policy["hostAuthorityID"], "authorityEpoch": policy["authorityEpoch"],
		"relayID": policy["relayID"], "relayGeneration": policy["relayGeneration"],
		"highestCapacityRevision": policy["capacityRevision"], "policyDigest": policy["policyDigest"],
		"capacityHeadDigest": headDigest, "previousWitnessDigest": previous,
		"operationID":                  policy["operationID"],
		"minimumRelayCapacityProtocol": policy["minimumRelayCapacityProtocol"]}
	version := windowsRelayCapacityRecordString(policy, "schemaVersion")
	domain, _ := windowsRelayCapacityRecordDomain("witness", version)
	payload, _ := json.Marshal(witness)
	witness["witnessMAC"] = windowsRelayCapacityRecordMAC(key, domain, payload)
	if _, err := windowsRelayCapacityVerifyWitness(witness, head, policy, key); err != nil {
		return nil, errWindowsRelayCapacityPolicyRecord
	}
	return witness, nil
}

func windowsRelayCapacitySameLineage(a, b map[string]any) bool {
	for _, field := range []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration"} {
		if windowsRelayCapacityRecordString(a, field) != windowsRelayCapacityRecordString(b, field) {
			return false
		}
	}
	return true
}

// storageState establishes internal P/M/H consistency only. A later Host
// coordinator must additionally prove current F, S/C, operator intent and
// the exact live Server before any command can authorize Relay OPEN.
func (j *windowsRelayCapacityPolicyJournal) storageState() (string, uint64, error) {
	if j == nil {
		return "", 0, errWindowsRelayCapacityPolicyRecord
	}
	var raw [3][][]byte
	for index, kind := range []string{"policy", "head", "witness"} {
		var err error
		raw[index], err = j.read(kind)
		if err != nil {
			return "", 0, errWindowsRelayCapacityPolicyRecord
		}
	}
	policies, heads, witnesses := raw[0], raw[1], raw[2]
	if len(policies) < len(witnesses) || len(witnesses) < len(heads) || len(policies)-len(heads) > 1 {
		return "", 0, errWindowsRelayCapacityPolicyRecord
	}
	var priorHead, priorWitness string = windowsRelayCapacityZeroDigest, windowsRelayCapacityZeroDigest
	var first map[string]any
	operations := map[string]bool{}
	var protocol uint64
	for index, rawPolicy := range policies {
		policy, err := windowsRelayCapacityDecodeRecord(rawPolicy)
		if err != nil || windowsRelayCapacityVerifyPolicy(policy, j.key) != nil {
			return "", 0, errWindowsRelayCapacityPolicyRecord
		}
		revision, _ := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(policy, "capacityRevision"), true)
		minimum, _ := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(policy, "minimumRelayCapacityProtocol"), true)
		operation := windowsRelayCapacityRecordString(policy, "operationID")
		if revision != uint64(index+1) || operations[operation] ||
			windowsRelayCapacityRecordString(policy, "previousHeadDigest") != priorHead ||
			index > 0 && (!windowsRelayCapacitySameLineage(first, policy) || minimum < protocol) {
			return "", 0, errWindowsRelayCapacityPolicyRecord
		}
		operations[operation] = true
		if index == 0 {
			first = policy
		}
		protocol = minimum
		var head map[string]any
		if index < len(heads) {
			head, err = windowsRelayCapacityDecodeRecord(heads[index])
		} else {
			head, err = windowsRelayCapacityMakeHead(policy, j.key)
		}
		if err != nil {
			return "", 0, errWindowsRelayCapacityPolicyRecord
		}
		headDigest, err := windowsRelayCapacityVerifyHead(head, policy, j.key)
		if err != nil {
			return "", 0, errWindowsRelayCapacityPolicyRecord
		}
		priorHead = headDigest
		if index < len(witnesses) {
			witness, err := windowsRelayCapacityDecodeRecord(witnesses[index])
			if err != nil || windowsRelayCapacityRecordString(witness, "previousWitnessDigest") != priorWitness {
				return "", 0, errWindowsRelayCapacityPolicyRecord
			}
			priorWitness, err = windowsRelayCapacityVerifyWitness(witness, head, policy, j.key)
			if err != nil {
				return "", 0, errWindowsRelayCapacityPolicyRecord
			}
		}
	}
	anchorPending, err := j.anchorState(policies)
	if err != nil {
		return "", 0, errWindowsRelayCapacityPolicyRecord
	}
	if anchorPending {
		return "ANCHOR_PENDING", uint64(len(heads)), nil
	}
	if len(policies) == 0 {
		return "EMPTY", 0, nil
	}
	if len(policies) == len(heads) && len(heads) == len(witnesses) {
		return "READY", uint64(len(heads)), nil
	}
	if len(policies) == len(witnesses) {
		return "PENDING_HEAD", uint64(len(heads)), nil
	}
	return "PENDING_POLICY", uint64(len(heads)), nil
}
