//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"strconv"
)

// The production first v2 transition must use the exact protected operator
// selection. The isolated writer below remains available to exercise its
// crash boundaries, but callers cannot substitute an unselected plan here.
func (j *windowsRelayCapacityPolicyJournal) commitSelectedFirstPolicyAfterDrainedLocked(
	lease *windowsRelayHostOperationLease, identity *windowsRelayCapacityHostIdentity,
	schema *windowsRelayCapacitySchemaJournal, relayID, generation,
	fRevision, fOperation, fHead, operation string, limits, plan map[string]any,
	verifyCurrentF func(string, string, string) bool,
	verifyDrained func(string) bool) (string, error) {
	if j == nil || lease == nil || lease.file == 0 || lease.control != j.control ||
		j.owner == nil || limits == nil || plan == nil {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	selected, err := readWindowsRelayCapacitySelectedPlan(lease.control, j.owner, relayID, generation)
	if err != nil {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	selectedLimits, ok := selected["limits"].(map[string]any)
	if !ok {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	selectedPlan, ok := selected["operatorPlan"].(map[string]any)
	if !ok {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	wantLimits, limitsErr := json.Marshal(selectedLimits)
	gotLimits, requestErr := json.Marshal(limits)
	wantPlan, planErr := json.Marshal(selectedPlan)
	gotPlan, proposedErr := json.Marshal(plan)
	if limitsErr != nil || requestErr != nil || planErr != nil || proposedErr != nil ||
		!bytes.Equal(wantLimits, gotLimits) || !bytes.Equal(wantPlan, gotPlan) {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	return j.commitAfterDrainedLocked(lease, identity, schema, relayID, generation,
		fRevision, fOperation, fHead, operation, 0, selectedLimits, selectedPlan,
		verifyCurrentF, verifyDrained)
}

// commitAfterDrainedLocked is the isolated A→P→M→H Host transition. Its
// callbacks may only recheck already observed, exact live evidence; neither
// callback may wait for Server IPC while operation.lock is held. This method
// does not issue C or authorize Relay OPEN.
func (j *windowsRelayCapacityPolicyJournal) commitAfterDrainedLocked(
	lease *windowsRelayHostOperationLease, identity *windowsRelayCapacityHostIdentity,
	schema *windowsRelayCapacitySchemaJournal, relayID, generation,
	fRevision, fOperation, fHead, operation string, expectedRevision uint64,
	limits map[string]any, plan map[string]any,
	verifyCurrentF func(string, string, string) bool,
	verifyDrained func(string) bool) (string, error) {
	if j == nil || lease == nil || lease.file == 0 || lease.control != j.control ||
		identity == nil || identity.control != j.control || schema == nil ||
		schema.identity == nil || schema.identity.control != j.control ||
		schema.identity.record != identity.record || schema.owner == nil ||
		schema.owner.String() != j.owner.String() ||
		verifyCurrentF == nil || verifyDrained == nil ||
		!windowsRelayCapacityRecordHex(relayID, false) ||
		!windowsRelayCapacityRecordHex(generation, false) ||
		!windowsRelayCapacityRecordHex(operation, false) ||
		!windowsRelayCapacityRecordHex(fOperation, false) ||
		!windowsRelayCapacityRecordHex(fHead, false) ||
		plan == nil || expectedRevision >= windowsRelayCapacityMaxInteger {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	if _, ok := windowsRelayCapacityRecordDecimal(fRevision, true); !ok {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	current, err := openWindowsRelayCapacityHostIdentity(j.control, identity.record.Project, j.owner)
	if err != nil || current.record != identity.record {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	phase, schemaRecord, err := schema.read()
	if err != nil || phase != "SCHEMA_CONFIRMED" || schemaRecord == nil ||
		schemaRecord.RelayID != relayID || schemaRecord.Generation != generation {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	state, revision, err := j.storageState()
	if err != nil || revision != expectedRevision && !(state == "READY" && revision == expectedRevision+1) ||
		state != "READY" && state != "EMPTY" && state != "ANCHOR_PENDING" &&
			state != "PENDING_POLICY" && state != "PENDING_HEAD" {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	policies, policyErr := j.read("policy")
	heads, headErr := j.read("head")
	witnesses, witnessErr := j.read("witness")
	anchors, anchorErr := j.read("anchor")
	if policyErr != nil || headErr != nil || witnessErr != nil || anchorErr != nil {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	if len(policies) < int(expectedRevision) || len(policies) > int(expectedRevision)+1 ||
		len(heads) < int(expectedRevision) || len(heads) > int(expectedRevision)+1 ||
		len(witnesses) < int(expectedRevision) || len(witnesses) > int(expectedRevision)+1 ||
		len(anchors) < int(expectedRevision) || len(anchors) > int(expectedRevision)+1 {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	previousHead, previousWitness, previousAnchor := windowsRelayCapacityZeroDigest,
		windowsRelayCapacityZeroDigest, windowsRelayCapacityZeroDigest
	if expectedRevision > 0 {
		priorHead, headErr := windowsRelayCapacityDecodeRecord(heads[expectedRevision-1])
		priorWitness, witnessErr := windowsRelayCapacityDecodeRecord(witnesses[expectedRevision-1])
		priorAnchor, anchorErr := windowsRelayCapacityDecodeRecord(anchors[expectedRevision-1])
		if headErr != nil || witnessErr != nil || anchorErr != nil {
			return "", errWindowsRelayCapacityPolicyRecord
		}
		version := windowsRelayCapacityRecordString(priorHead, "schemaVersion")
		domain, ok := windowsRelayCapacityRecordDomain("head", version)
		if !ok {
			return "", errWindowsRelayCapacityPolicyRecord
		}
		payload, _ := windowsRelayCapacityRecordPayload(priorHead, "headMAC")
		previousHead = windowsRelayCapacityRecordDigest(domain, payload)
		payload, _ = windowsRelayCapacityRecordPayload(priorWitness, "witnessMAC")
		domain, _ = windowsRelayCapacityRecordDomain("witness", version)
		previousWitness = windowsRelayCapacityRecordDigest(domain, payload)
		previousAnchor = windowsRelayCapacityRecordString(priorAnchor, "anchorDigest")
	}
	policy, err := windowsRelayCapacityMakePolicy(identity.record, relayID, generation, fHead,
		strconv.FormatUint(expectedRevision+1, 10), previousHead, operation, limits, plan, j.key)
	if err != nil {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	if expectedRevision > 0 {
		previousPolicy, policyErr := windowsRelayCapacityDecodeRecord(policies[expectedRevision-1])
		previousAnchorRecord, anchorErr := windowsRelayCapacityDecodeRecord(anchors[expectedRevision-1])
		if policyErr != nil || anchorErr != nil || !windowsRelayCapacitySameLineage(previousPolicy, policy) {
			return "", errWindowsRelayCapacityPolicyRecord
		}
		priorProtocol, _ := windowsRelayCapacityRecordDecimal(
			windowsRelayCapacityRecordString(previousPolicy, "minimumRelayCapacityProtocol"), true)
		currentProtocol, _ := windowsRelayCapacityRecordDecimal(
			windowsRelayCapacityRecordString(policy, "minimumRelayCapacityProtocol"), true)
		priorF, _ := windowsRelayCapacityRecordDecimal(
			windowsRelayCapacityRecordString(previousAnchorRecord, "anchorFRevision"), true)
		currentF, _ := windowsRelayCapacityRecordDecimal(fRevision, true)
		if currentProtocol < priorProtocol || currentF < priorF || currentF == priorF &&
			(fOperation != windowsRelayCapacityRecordString(previousAnchorRecord, "anchorFOperation") ||
				fHead != windowsRelayCapacityRecordString(previousAnchorRecord, "anchorFHead")) {
			return "", errWindowsRelayCapacityPolicyRecord
		}
	}
	for index := 0; index < int(expectedRevision); index++ {
		prior, err := windowsRelayCapacityDecodeRecord(policies[index])
		if err != nil || windowsRelayCapacityRecordString(prior, "operationID") == operation {
			return "", errWindowsRelayCapacityPolicyRecord
		}
	}
	anchor, err := windowsRelayCapacityMakeAnchor(policy, fRevision, fOperation, fHead, previousAnchor, j.key)
	if err != nil {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	head, err := windowsRelayCapacityMakeHead(policy, j.key)
	if err != nil {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	witness, err := windowsRelayCapacityMakeWitness(policy, head, previousWitness, j.key)
	if err != nil {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	encode := func(value map[string]any) []byte { raw, _ := json.Marshal(value); return raw }
	parts := []struct {
		kind string
		raw  [][]byte
		want []byte
	}{
		{"anchor", anchors, encode(anchor)}, {"policy", policies, encode(policy)},
		{"witness", witnesses, encode(witness)}, {"head", heads, encode(head)},
	}
	// An existing suffix must be the exact same attempt. A newer or foreign
	// intent cannot be converted into a fresh policy by retrying this call.
	for _, part := range parts {
		if len(part.raw) > int(expectedRevision) && !bytes.Equal(part.raw[expectedRevision], part.want) {
			return "", errWindowsRelayCapacityPolicyRecord
		}
	}
	policyDigest := windowsRelayCapacityRecordString(policy, "policyDigest")
	if !verifyCurrentF(fRevision, fOperation, fHead) || !verifyDrained(policyDigest) {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	for _, part := range parts {
		if len(part.raw) == int(expectedRevision) {
			if err := j.appendFrame(lease, part.kind, part.want); err != nil {
				return "", errWindowsRelayCapacityPolicyRecord
			}
		}
	}
	if state, committed, err := j.storageState(); err != nil || state != "READY" ||
		committed != expectedRevision+1 {
		return "", errWindowsRelayCapacityPolicyRecord
	}
	return policyDigest, nil
}
