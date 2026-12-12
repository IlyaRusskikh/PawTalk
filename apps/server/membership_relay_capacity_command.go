package main

import (
	"bytes"
	"encoding/json"
	"strconv"
)

// EAR-23 command and projection codecs are isolated prerequisites. They cover
// DRAIN and an atomic prepare-and-OPEN candidate only. GET_DESIRED_STATE,
// GET_RUNTIME_STATUS, separate PREPARE_OWNER, CLOSE, and ACK semantics remain
// to be specified and verified before a production lifecycle wire is enabled.
// A command has no embedded authenticator: a future caller must first
// authenticate the Host transport, process binding, and current Host authority.
const relayCapacityCommandLimit = 4096
const relayCapacityProjectionLimit = 2048
const relayCapacityCommandDomain = "pawtalk/relay-capacity/command/v1"

var relayCapacityCommandFields = []string{"wireVersion", "commandRevision", "operationID", "desiredState", "hostAuthorityID", "authorityEpoch", "hostAuthorityHead", "relayID", "relayGeneration", "capacityRevision", "policyDigest", "runtimeInstanceID", "sessionNonce"}
var relayCapacityProjectionFields = []string{"schemaVersion", "hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration", "capacityRevision", "policyDigest", "capacityHeadDigest"}

type relayCapacityCommand struct {
	record   map[string]any
	digest   string
	revision uint64
}

type relayCapacityCommandExpectation struct {
	hostAuthorityHead string
	runtimeInstanceID string
	sessionNonce      string
	previous          *relayCapacityCommand
	projection        []byte
}

func decodeRelayCapacityCommand(raw []byte) (*relayCapacityCommand, error) {
	if len(raw) == 0 || len(raw) > relayCapacityCommandLimit {
		return nil, errRelayCapacityRecord
	}
	record, err := decodeRelayCapacityRecord(raw)
	if err != nil || !relayCapacityFields(record, relayCapacityCommandFields) ||
		relayCapacityString(record, "wireVersion") != "1" ||
		!relayCapacityDecimal(relayCapacityString(record, "commandRevision"), true) ||
		!relayCapacityDecimal(relayCapacityString(record, "capacityRevision"), true) {
		return nil, errRelayCapacityRecord
	}
	for _, field := range []string{"operationID", "hostAuthorityID", "authorityEpoch", "hostAuthorityHead", "relayID", "relayGeneration", "policyDigest", "runtimeInstanceID", "sessionNonce"} {
		if !relayCapacityHex(relayCapacityString(record, field), false) {
			return nil, errRelayCapacityRecord
		}
	}
	action := relayCapacityString(record, "desiredState")
	if action != "DRAIN" && action != "OPEN" {
		return nil, errRelayCapacityRecord
	}
	revision, err := strconv.ParseUint(relayCapacityString(record, "commandRevision"), 10, 64)
	if err != nil {
		return nil, errRelayCapacityRecord
	}
	return &relayCapacityCommand{record: record, digest: relayCapacityDigest(relayCapacityCommandDomain, raw), revision: revision}, nil
}

func decodeRelayCapacityProjection(raw []byte) (map[string]any, error) {
	if len(raw) == 0 || len(raw) > relayCapacityProjectionLimit {
		return nil, errRelayCapacityRecord
	}
	record, err := decodeRelayCapacityRecord(raw)
	if err != nil || !relayCapacityFields(record, relayCapacityProjectionFields) ||
		relayCapacityString(record, "schemaVersion") != "1" ||
		!relayCapacityDecimal(relayCapacityString(record, "capacityRevision"), true) {
		return nil, errRelayCapacityRecord
	}
	for _, field := range []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration", "policyDigest", "capacityHeadDigest"} {
		if !relayCapacityHex(relayCapacityString(record, field), false) {
			return nil, errRelayCapacityRecord
		}
	}
	return record, nil
}

// verifyRelayCapacityCommandOffline checks record MACs for isolated codec tests.
// The Host MAC key must NEVER be sent to Server in production. A production
// verifier instead needs an authenticated Host attestation, a proof connecting
// the historical H authorityAnchor to the current Host floor, and S persistence.
// This function does not authorize OPEN or DRAIN and has no runtime caller.
func verifyRelayCapacityCommandOffline(rawCommand, rawPolicy, rawHead, rawWitness []byte, key [32]byte,
	expected relayCapacityCommandExpectation) (*relayCapacityCommand, []byte, error) {
	command, err := decodeRelayCapacityCommand(rawCommand)
	if err != nil || !relayCapacityHex(expected.hostAuthorityHead, false) ||
		!relayCapacityHex(expected.runtimeInstanceID, false) || !relayCapacityHex(expected.sessionNonce, false) {
		return nil, nil, errRelayCapacityRecord
	}
	policy, err := decodeRelayCapacityRecord(rawPolicy)
	if err != nil || verifyRelayCapacityPolicy(policy, key) != nil {
		return nil, nil, errRelayCapacityRecord
	}
	head, err := decodeRelayCapacityRecord(rawHead)
	if err != nil {
		return nil, nil, errRelayCapacityRecord
	}
	headDigest, err := verifyRelayCapacityHead(head, policy, key)
	if err != nil {
		return nil, nil, errRelayCapacityRecord
	}
	witness, err := decodeRelayCapacityRecord(rawWitness)
	if err != nil || verifyRelayCapacityWitness(witness, head, policy, key) != nil {
		return nil, nil, errRelayCapacityRecord
	}
	for _, field := range []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration", "capacityRevision", "policyDigest"} {
		if relayCapacityString(command.record, field) != relayCapacityString(policy, field) {
			return nil, nil, errRelayCapacityRecord
		}
	}
	if relayCapacityString(command.record, "hostAuthorityHead") != expected.hostAuthorityHead ||
		relayCapacityString(command.record, "runtimeInstanceID") != expected.runtimeInstanceID ||
		relayCapacityString(command.record, "sessionNonce") != expected.sessionNonce ||
		relayCapacityString(witness, "capacityHeadDigest") != headDigest {
		return nil, nil, errRelayCapacityRecord
	}
	if previous := expected.previous; previous != nil {
		if command.revision < previous.revision ||
			command.revision == previous.revision && command.digest != previous.digest {
			return nil, nil, errRelayCapacityRecord
		}
	}
	projection := map[string]any{
		"schemaVersion": "1", "hostAuthorityID": relayCapacityString(policy, "hostAuthorityID"),
		"authorityEpoch": relayCapacityString(policy, "authorityEpoch"), "relayID": relayCapacityString(policy, "relayID"),
		"relayGeneration": relayCapacityString(policy, "relayGeneration"), "capacityRevision": relayCapacityString(policy, "capacityRevision"),
		"policyDigest": relayCapacityString(policy, "policyDigest"), "capacityHeadDigest": headDigest,
	}
	projectionRaw, err := json.Marshal(projection)
	if err != nil || len(projectionRaw) > relayCapacityProjectionLimit {
		return nil, nil, errRelayCapacityRecord
	}
	currentRevision, _ := strconv.ParseUint(relayCapacityString(projection, "capacityRevision"), 10, 64)
	if len(expected.projection) == 0 {
		// A missing projection is only a genesis case. An established Server
		// must not silently adopt a later Host snapshot after losing its S row.
		if currentRevision != 1 || relayCapacityString(policy, "previousHeadDigest") != relayCapacityZeroDigest {
			return nil, nil, errRelayCapacityRecord
		}
	} else {
		prior, err := decodeRelayCapacityProjection(expected.projection)
		if err != nil {
			return nil, nil, errRelayCapacityRecord
		}
		for _, field := range []string{"hostAuthorityID", "authorityEpoch", "relayID"} {
			if relayCapacityString(prior, field) != relayCapacityString(projection, field) {
				return nil, nil, errRelayCapacityRecord
			}
		}
		priorRevision, _ := strconv.ParseUint(relayCapacityString(prior, "capacityRevision"), 10, 64)
		if currentRevision == priorRevision {
			if !bytes.Equal(expected.projection, projectionRaw) {
				return nil, nil, errRelayCapacityRecord
			}
		} else if currentRevision != priorRevision+1 ||
			relayCapacityString(policy, "previousHeadDigest") != relayCapacityString(prior, "capacityHeadDigest") {
			return nil, nil, errRelayCapacityRecord
		}
	}
	return command, projectionRaw, nil
}
