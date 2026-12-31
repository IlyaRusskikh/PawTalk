//go:build windows

package main

import (
	"crypto/hmac"
	"encoding/json"
	"strconv"
)

const windowsRelayV2ApprovalDomain = "pawtalk/relay-capacity/operator-plan/v5"

var windowsRelayV2ApprovalFields = []string{"schemaVersion", "relayID", "relayGeneration",
	"headRevision", "headOperation", "headDigest", "operationID", "policy", "splitDigest",
	"approvalDigest", "approvalMAC"}

func makeWindowsRelayV2BudgetApproval(relayID, generation string, head windowsRelayAuthorityHead,
	operation string, policy map[string]any, key [32]byte) (map[string]any, error) {
	if key == [32]byte{} || !head.valid() || head.Revision > 1<<53-1 ||
		!windowsRelayLaunchHex(operation, 64) || operation == head.Operation {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	split, err := windowsRelayV2BudgetSplitDigest(relayID, generation, policy)
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	record := map[string]any{"schemaVersion": "5", "relayID": relayID, "relayGeneration": generation,
		"headRevision": strconv.FormatUint(head.Revision, 10), "headOperation": head.Operation,
		"headDigest": head.Digest, "operationID": operation, "policy": policy, "splitDigest": split}
	payload, err := json.Marshal(record)
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	record["approvalDigest"] = windowsRelayCapacityRecordDigest(windowsRelayV2ApprovalDomain, payload)
	record["approvalMAC"] = windowsRelayCapacityRecordMAC(key, windowsRelayV2ApprovalDomain, payload)
	return record, nil
}

func verifyWindowsRelayV2BudgetApproval(raw []byte, relayID, generation string,
	head windowsRelayAuthorityHead, key [32]byte) (map[string]any, error) {
	if key == [32]byte{} || !head.valid() || head.Revision > 1<<53-1 || len(raw) == 0 || len(raw) > 8192 {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	record, err := windowsRelayCapacityDecodeRecord(raw)
	if err != nil || !windowsRelayCapacityExactFields(record, windowsRelayV2ApprovalFields) ||
		windowsRelayCapacityRecordString(record, "schemaVersion") != "5" ||
		windowsRelayCapacityRecordString(record, "relayID") != relayID ||
		windowsRelayCapacityRecordString(record, "relayGeneration") != generation ||
		windowsRelayCapacityRecordString(record, "headRevision") != strconv.FormatUint(head.Revision, 10) ||
		windowsRelayCapacityRecordString(record, "headOperation") != head.Operation ||
		windowsRelayCapacityRecordString(record, "headDigest") != head.Digest ||
		!windowsRelayLaunchHex(windowsRelayCapacityRecordString(record, "operationID"), 64) ||
		windowsRelayCapacityRecordString(record, "operationID") == head.Operation {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	policy, ok := record["policy"].(map[string]any)
	if !ok {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	split, err := windowsRelayV2BudgetSplitDigest(relayID, generation, policy)
	if err != nil || windowsRelayCapacityRecordString(record, "splitDigest") != split {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	payloadRecord := make(map[string]any, len(record)-2)
	for name, value := range record {
		if name != "approvalDigest" && name != "approvalMAC" {
			payloadRecord[name] = value
		}
	}
	payload, err := json.Marshal(payloadRecord)
	if err != nil || !hmac.Equal([]byte(windowsRelayCapacityRecordString(record, "approvalDigest")),
		[]byte(windowsRelayCapacityRecordDigest(windowsRelayV2ApprovalDomain, payload))) ||
		!windowsRelayCapacityRecordAuth(windowsRelayCapacityRecordString(record, "approvalMAC"),
			key, windowsRelayV2ApprovalDomain, payload) {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	return record, nil
}
