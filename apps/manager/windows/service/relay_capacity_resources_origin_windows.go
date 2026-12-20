//go:build windows

package main

import (
	"encoding/json"

	"golang.org/x/sys/windows"
)

// The protected intent records the F head at the exact one-use handoff. The
// first policy authenticates this historical head against the Host floor
// before accepting the claim after broker bootstrap advances F.
func windowsRelayResourcesOriginF(lease *windowsRelayHostOperationLease,
	owner *windows.SID, runtime string) (windowsRelaySchemaObservation, bool) {
	denied := windowsRelaySchemaObservation{}
	if lease == nil || lease.file == 0 || owner == nil || !owner.IsValid() {
		return denied, false
	}
	_, path, ok := windowsRelayResourcesIntentPath(lease.control, runtime)
	if !ok {
		return denied, false
	}
	raw, err := windowsRelayCapacityReadProtected(path, owner, 2048)
	if err != nil || !windowsRelayCapacityJournalCanonical(raw) {
		return denied, false
	}
	var record map[string]any
	if json.Unmarshal(raw, &record) != nil || !windowsRelayCapacityExactFields(record,
		[]string{"schemaVersion", "project", "relayID", "relayGeneration", "runtimeInstanceID",
			"sessionNonce", "nonce", "planDigest", "stateBinding", "targetPID", "fRevision", "fOperation", "fDigest"}) ||
		windowsRelayCapacityRecordString(record, "schemaVersion") != "1" ||
		windowsRelayCapacityRecordString(record, "runtimeInstanceID") != runtime {
		return denied, false
	}
	f := windowsRelaySchemaObservation{state: "EMPTY",
		revision:  windowsRelayCapacityRecordString(record, "fRevision"),
		operation: windowsRelayCapacityRecordString(record, "fOperation"),
		digest:    windowsRelayCapacityRecordString(record, "fDigest")}
	if _, ok := windowsRelayCapacityRecordDecimal(f.revision, true); !ok ||
		!windowsRelayCapacityRecordHex(f.operation, false) ||
		!windowsRelayCapacityRecordHex(f.digest, false) {
		return denied, false
	}
	return f, true
}

func windowsRelayFirstPolicyFProgression(schema, resource, current windowsRelaySchemaObservation) bool {
	if schema.state != "ABSENT" || resource.state != "EMPTY" ||
		schema.operation != resource.operation || schema.digest != resource.digest ||
		current.operation == resource.operation || current.digest == resource.digest {
		return false
	}
	schemaRevision, schemaOK := windowsRelayCapacityRecordDecimal(schema.revision, true)
	resourceRevision, resourceOK := windowsRelayCapacityRecordDecimal(resource.revision, true)
	currentRevision, currentOK := windowsRelayCapacityRecordDecimal(current.revision, true)
	return schemaOK && resourceOK && currentOK && schemaRevision == resourceRevision &&
		currentRevision == resourceRevision+2
}
