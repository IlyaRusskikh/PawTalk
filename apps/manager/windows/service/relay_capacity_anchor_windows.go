//go:build windows

package main

import (
	"crypto/hmac"
	"encoding/json"
)

const windowsRelayCapacityAnchorDomain = "pawtalk/relay-capacity/authority-anchor/v1"

var windowsRelayCapacityAnchorFields = []string{"schemaVersion", "hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration", "capacityRevision", "policyDigest", "anchorFRevision", "anchorFOperation", "anchorFHead", "previousAnchorDigest", "anchorDigest", "anchorMAC"}

func windowsRelayCapacityMakeAnchor(policy map[string]any, fRevision, fOperation, fHead,
	previous string, key [32]byte) (map[string]any, error) {
	if windowsRelayCapacityVerifyPolicy(policy, key) != nil ||
		windowsRelayCapacityRecordString(policy, "authorityAnchor") != fHead ||
		!windowsRelayCapacityRecordHex(fOperation, false) || !windowsRelayCapacityRecordHex(fHead, false) ||
		!windowsRelayCapacityRecordHex(previous, true) {
		return nil, errWindowsRelayCapacityPolicyRecord
	}
	if _, ok := windowsRelayCapacityRecordDecimal(fRevision, true); !ok {
		return nil, errWindowsRelayCapacityPolicyRecord
	}
	anchor := map[string]any{"schemaVersion": "1", "hostAuthorityID": policy["hostAuthorityID"],
		"authorityEpoch": policy["authorityEpoch"], "relayID": policy["relayID"],
		"relayGeneration": policy["relayGeneration"], "capacityRevision": policy["capacityRevision"],
		"policyDigest": policy["policyDigest"], "anchorFRevision": fRevision,
		"anchorFOperation": fOperation, "anchorFHead": fHead, "previousAnchorDigest": previous}
	payload, _ := json.Marshal(anchor)
	anchor["anchorDigest"] = windowsRelayCapacityRecordDigest(windowsRelayCapacityAnchorDomain, payload)
	anchor["anchorMAC"] = windowsRelayCapacityRecordMAC(key, windowsRelayCapacityAnchorDomain, payload)
	return anchor, nil
}

func windowsRelayCapacityVerifyAnchor(anchor, policy map[string]any, key [32]byte) error {
	if !windowsRelayCapacityExactFields(anchor, windowsRelayCapacityAnchorFields) ||
		windowsRelayCapacityRecordString(anchor, "schemaVersion") != "1" || key == [32]byte{} {
		return errWindowsRelayCapacityPolicyRecord
	}
	for _, field := range []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration",
		"policyDigest", "anchorFOperation", "anchorFHead", "anchorDigest", "anchorMAC"} {
		if !windowsRelayCapacityRecordHex(windowsRelayCapacityRecordString(anchor, field), false) {
			return errWindowsRelayCapacityPolicyRecord
		}
	}
	if !windowsRelayCapacityRecordHex(windowsRelayCapacityRecordString(anchor, "previousAnchorDigest"), true) {
		return errWindowsRelayCapacityPolicyRecord
	}
	for _, field := range []string{"capacityRevision", "anchorFRevision"} {
		if _, ok := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(anchor, field), true); !ok {
			return errWindowsRelayCapacityPolicyRecord
		}
	}
	payload, err := windowsRelayCapacityRecordPayload(anchor, "anchorDigest", "anchorMAC")
	if err != nil || !hmac.Equal([]byte(windowsRelayCapacityRecordString(anchor, "anchorDigest")),
		[]byte(windowsRelayCapacityRecordDigest(windowsRelayCapacityAnchorDomain, payload))) ||
		!windowsRelayCapacityRecordAuth(windowsRelayCapacityRecordString(anchor, "anchorMAC"), key,
			windowsRelayCapacityAnchorDomain, payload) {
		return errWindowsRelayCapacityPolicyRecord
	}
	if policy != nil {
		if windowsRelayCapacityVerifyPolicy(policy, key) != nil ||
			windowsRelayCapacityRecordString(anchor, "anchorFHead") != windowsRelayCapacityRecordString(policy, "authorityAnchor") {
			return errWindowsRelayCapacityPolicyRecord
		}
		for _, field := range []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration",
			"capacityRevision", "policyDigest"} {
			if windowsRelayCapacityRecordString(anchor, field) != windowsRelayCapacityRecordString(policy, field) {
				return errWindowsRelayCapacityPolicyRecord
			}
		}
	}
	return nil
}

// An A record precedes its exact P. A pending A remains visible after a crash
// and cannot be mistaken for a ready policy. This is only internal lineage;
// an independent current-F proof is still required by the Host coordinator.
func (j *windowsRelayCapacityPolicyJournal) anchorState(policies [][]byte) (bool, error) {
	anchors, err := j.read("anchor")
	if err != nil || len(anchors) < len(policies) || len(anchors) > len(policies)+1 {
		return false, errWindowsRelayCapacityPolicyRecord
	}
	previous := windowsRelayCapacityZeroDigest
	var first map[string]any
	var lastFRevision uint64
	var lastFOperation, lastFHead string
	for index, raw := range anchors {
		anchor, err := windowsRelayCapacityDecodeRecord(raw)
		if err != nil || windowsRelayCapacityVerifyAnchor(anchor, nil, j.key) != nil {
			return false, errWindowsRelayCapacityPolicyRecord
		}
		fRevision, _ := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(anchor, "anchorFRevision"), true)
		capacityRevision, _ := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(anchor, "capacityRevision"), true)
		fOperation := windowsRelayCapacityRecordString(anchor, "anchorFOperation")
		fHead := windowsRelayCapacityRecordString(anchor, "anchorFHead")
		if capacityRevision != uint64(index+1) ||
			windowsRelayCapacityRecordString(anchor, "previousAnchorDigest") != previous ||
			index > 0 && (!windowsRelayCapacitySameLineage(first, anchor) ||
				fRevision < lastFRevision || fRevision == lastFRevision &&
				(fOperation != lastFOperation || fHead != lastFHead)) {
			return false, errWindowsRelayCapacityPolicyRecord
		}
		if index < len(policies) {
			policy, err := windowsRelayCapacityDecodeRecord(policies[index])
			if err != nil || windowsRelayCapacityVerifyAnchor(anchor, policy, j.key) != nil {
				return false, errWindowsRelayCapacityPolicyRecord
			}
		}
		if index == 0 {
			first = anchor
		}
		previous = windowsRelayCapacityRecordString(anchor, "anchorDigest")
		lastFRevision, lastFOperation, lastFHead = fRevision, fOperation, fHead
	}
	return len(anchors) > len(policies), nil
}
