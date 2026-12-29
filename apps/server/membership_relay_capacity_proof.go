package main

import (
	"errors"
	"strconv"
)

// GET_CAPACITY is a separate bounded exchange because the full P/H/M/C bundle
// nearly fills the 4096-byte Host frame. This codec checks the inner content
// only. Callers MUST first authenticate the exact live Host transport
// and require Host verification of F lineage, A/P/M/H and C. Parsing this
// content never authorizes OPEN or access to the Host record MAC key.
var errRelayCapacityProofContent = errors.New("unqualified Relay capacity proof content")

const relayCapacityProofLimit = 4096

var relayCapacityProofFields = []string{
	"wireVersion", "kind", "requestNonce", "runtimeInstanceID", "sessionNonce",
	"commandRevision", "operationID", "commandDigest", "hostAuthorityID",
	"authorityEpoch", "relayID", "relayGeneration", "capacityRevision",
	"policyDigest", "capacityHeadDigest", "previousHeadDigest", "witnessDigest",
	"minimumRelayCapacityProtocol", "anchorFRevision", "anchorFOperation",
	"anchorFHead", "currentFRevision", "currentFOperation", "currentFHead",
	"limits", "issuedAtMS", "expiresAtMS",
}

type relayCapacityProofContent struct {
	record map[string]any
	limits map[string]any
	typing *relayCapacityTypingBudget // assigned only after exact Host operator-plan comparison
}

func decodeRelayCapacityProofContent(raw []byte, command *relayCapacityCommand,
	requestNonce string, priorProjection []byte, nowMS uint64) (*relayCapacityProofContent, error) {
	if command == nil || len(raw) == 0 || len(raw) > relayCapacityProofLimit ||
		!relayCapacityHex(requestNonce, false) || nowMS == 0 || nowMS > relayHostSafeInteger {
		return nil, errRelayCapacityProofContent
	}
	proof, err := decodeRelayCapacityRecord(raw)
	if err != nil || !relayCapacityFields(proof, relayCapacityProofFields) ||
		relayCapacityString(proof, "wireVersion") != "1" ||
		relayCapacityString(proof, "kind") != "CAPACITY_PROOF" ||
		relayCapacityString(proof, "requestNonce") != requestNonce ||
		(relayCapacityString(proof, "minimumRelayCapacityProtocol") != "1" &&
			relayCapacityString(proof, "minimumRelayCapacityProtocol") != "2") {
		return nil, errRelayCapacityProofContent
	}
	for _, field := range []string{"runtimeInstanceID", "sessionNonce", "operationID",
		"commandDigest", "hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration",
		"policyDigest", "capacityHeadDigest", "witnessDigest", "anchorFOperation",
		"anchorFHead", "currentFOperation", "currentFHead"} {
		if !relayCapacityHex(relayCapacityString(proof, field), false) {
			return nil, errRelayCapacityProofContent
		}
	}
	if !relayCapacityHex(relayCapacityString(proof, "previousHeadDigest"), true) {
		return nil, errRelayCapacityProofContent
	}
	for _, field := range []string{"commandRevision", "capacityRevision", "anchorFRevision",
		"currentFRevision", "issuedAtMS", "expiresAtMS"} {
		if !relayCapacityDecimal(relayCapacityString(proof, field), true) {
			return nil, errRelayCapacityProofContent
		}
	}
	issued, _ := strconv.ParseUint(relayCapacityString(proof, "issuedAtMS"), 10, 64)
	expires, _ := strconv.ParseUint(relayCapacityString(proof, "expiresAtMS"), 10, 64)
	anchorRevision, _ := strconv.ParseUint(relayCapacityString(proof, "anchorFRevision"), 10, 64)
	currentRevision, _ := strconv.ParseUint(relayCapacityString(proof, "currentFRevision"), 10, 64)
	if expires <= issued || expires-issued > 5000 || nowMS < issued || nowMS >= expires ||
		currentRevision < anchorRevision ||
		currentRevision == anchorRevision && (relayCapacityString(proof, "currentFHead") != relayCapacityString(proof, "anchorFHead") ||
			relayCapacityString(proof, "currentFOperation") != relayCapacityString(proof, "anchorFOperation")) {
		return nil, errRelayCapacityProofContent
	}
	for proofField, commandField := range map[string]string{
		"runtimeInstanceID": "runtimeInstanceID", "sessionNonce": "sessionNonce",
		"commandRevision": "commandRevision", "operationID": "operationID",
		"hostAuthorityID": "hostAuthorityID", "authorityEpoch": "authorityEpoch",
		"relayID": "relayID", "relayGeneration": "relayGeneration",
		"capacityRevision": "capacityRevision", "policyDigest": "policyDigest",
		"currentFHead": "hostAuthorityHead",
	} {
		if relayCapacityString(proof, proofField) != relayCapacityString(command.record, commandField) {
			return nil, errRelayCapacityProofContent
		}
	}
	if relayCapacityString(command.record, "desiredState") != "OPEN" ||
		relayCapacityString(proof, "commandDigest") != command.digest {
		return nil, errRelayCapacityProofContent
	}
	limits, ok := proof["limits"].(map[string]any)
	if !ok || !relayCapacityFields(limits, relayCapacityLimitFields) {
		return nil, errRelayCapacityProofContent
	}
	for _, field := range relayCapacityLimitFields {
		if !relayCapacityDecimal(relayCapacityString(limits, field), true) {
			return nil, errRelayCapacityProofContent
		}
	}
	capacityRevision, _ := strconv.ParseUint(relayCapacityString(proof, "capacityRevision"), 10, 64)
	if len(priorProjection) == 0 {
		if capacityRevision != 1 || relayCapacityString(proof, "previousHeadDigest") != relayCapacityZeroDigest {
			return nil, errRelayCapacityProofContent
		}
	} else {
		prior, err := decodeRelayCapacityProjection(priorProjection)
		if err != nil {
			return nil, errRelayCapacityProofContent
		}
		priorRevision, _ := strconv.ParseUint(relayCapacityString(prior, "capacityRevision"), 10, 64)
		for _, field := range []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration"} {
			if relayCapacityString(proof, field) != relayCapacityString(prior, field) {
				return nil, errRelayCapacityProofContent
			}
		}
		if capacityRevision == priorRevision {
			for _, field := range []string{"policyDigest", "capacityHeadDigest"} {
				if relayCapacityString(proof, field) != relayCapacityString(prior, field) {
					return nil, errRelayCapacityProofContent
				}
			}
		} else if capacityRevision != priorRevision+1 ||
			relayCapacityString(proof, "previousHeadDigest") != relayCapacityString(prior, "capacityHeadDigest") {
			return nil, errRelayCapacityProofContent
		}
	}
	// Content validation does not replace a live authenticated Host exchange.
	return &relayCapacityProofContent{record: proof, limits: limits}, nil
}
