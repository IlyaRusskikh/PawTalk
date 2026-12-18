//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"strconv"
	"time"
)

var errWindowsRelayCapacityProof = errors.New("Windows Relay capacity proof is unavailable")

const windowsRelayCapacityProofLimit = 4096

func windowsRelayCapacityProjection(policy, head map[string]any, key [32]byte) (map[string]string, error) {
	digest, err := windowsRelayCapacityVerifyHead(head, policy, key)
	if err != nil {
		return nil, errWindowsRelayCapacityProof
	}
	projection := map[string]string{"schemaVersion": "1", "capacityHeadDigest": digest}
	for _, name := range []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration",
		"capacityRevision", "policyDigest"} {
		projection[name] = windowsRelayCapacityRecordString(policy, name)
	}
	return projection, nil
}

func windowsRelayCapacityMatchesProjection(actual, expected map[string]string) bool {
	if len(actual) != len(expected) {
		return false
	}
	for field, value := range expected {
		if actual[field] != value {
			return false
		}
	}
	return true
}

// The caller holds the Host operation lock and supplies a verified floor
// lineage plus a freshly signed observation from this exact Server session.
// The content returned here is not a wire response and has no authority until
// the outer exchange authenticates its nonce, process and current Host state.
func windowsRelayCapacityProofLocked(lease *windowsRelayHostOperationLease,
	floor windowsRelayFloorSnapshot, identity *windowsRelayCapacityHostIdentity,
	policyJournal *windowsRelayCapacityPolicyJournal, commandJournal *windowsRelayCapacityCommandJournal,
	binding windowsRelayWorkerBinding, runtime string, observed []byte,
	requestNonce string, nowMS uint64) (map[string]any, error) {
	if lease == nil || lease.file == 0 || identity == nil || policyJournal == nil || commandJournal == nil ||
		lease.control != identity.control || lease.control != policyJournal.control ||
		lease.control != commandJournal.control || policyJournal.key == [32]byte{} ||
		commandJournal.identity != identity.record ||
		binding.Project != identity.record.Project ||
		!windowsRelayCapacityRecordHex(requestNonce, false) ||
		nowMS == 0 || nowMS > windowsRelayCapacityMaxInteger-5000 ||
		!validWindowsRelayCapacityObservation(observed, binding) {
		return nil, errWindowsRelayCapacityProof
	}
	state, revision, err := policyJournal.storageState()
	if err != nil || state != "READY" || revision == 0 {
		return nil, errWindowsRelayCapacityProof
	}
	var lists [4][][]byte
	for index, kind := range []string{"policy", "head", "witness", "anchor"} {
		lists[index], err = policyJournal.read(kind)
		if err != nil || len(lists[index]) != int(revision) {
			return nil, errWindowsRelayCapacityProof
		}
	}
	decode := func(raw []byte) (map[string]any, error) {
		value, err := windowsRelayCapacityDecodeRecord(raw)
		if err != nil {
			return nil, errWindowsRelayCapacityProof
		}
		return value, nil
	}
	policy, err := decode(lists[0][revision-1])
	if err != nil {
		return nil, err
	}
	head, err := decode(lists[1][revision-1])
	if err != nil {
		return nil, err
	}
	witness, err := decode(lists[2][revision-1])
	if err != nil {
		return nil, err
	}
	anchor, err := decode(lists[3][revision-1])
	if err != nil || windowsRelayCapacityVerifyAnchor(anchor, policy, policyJournal.key) != nil {
		return nil, errWindowsRelayCapacityProof
	}
	projection, err := windowsRelayCapacityProjection(policy, head, policyJournal.key)
	if err != nil {
		return nil, err
	}
	witnessDigest, err := windowsRelayCapacityVerifyWitness(witness, head, policy, policyJournal.key)
	if err != nil {
		return nil, errWindowsRelayCapacityProof
	}
	records, err := commandJournal.readLocked()
	if err != nil || len(records) == 0 {
		return nil, errWindowsRelayCapacityProof
	}
	last := records[len(records)-1]
	phase := windowsRelayCapacityRecordString(last, "phase")
	if phase == "OPEN_CONFIRMED" && revision == 1 &&
		windowsRelayCapacityRecordString(last, "schemaVersion") != "2" {
		return nil, errWindowsRelayCapacityProof
	}
	command, ok := last["command"].(map[string]any)
	if !ok || (phase != "OPEN_INTENT" && phase != "OPEN_CONFIRMED") ||
		windowsRelayCapacityRecordString(command, "desiredState") != "OPEN" ||
		windowsRelayCapacityRecordString(command, "runtimeInstanceID") != runtime ||
		windowsRelayCapacityRecordString(command, "relayID") != binding.RelayID ||
		windowsRelayCapacityRecordString(command, "relayGeneration") != binding.Generation {
		return nil, errWindowsRelayCapacityProof
	}
	for _, field := range []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration",
		"capacityRevision", "policyDigest"} {
		if windowsRelayCapacityRecordString(policy, field) != windowsRelayCapacityRecordString(command, field) {
			return nil, errWindowsRelayCapacityProof
		}
	}
	if windowsRelayCapacityRecordString(policy, "hostAuthorityID") != identity.record.HostAuthorityID ||
		windowsRelayCapacityRecordString(policy, "authorityEpoch") != identity.record.AuthorityEpoch ||
		windowsRelayCapacityRecordString(policy, "capacityRevision") != strconv.FormatUint(revision, 10) {
		return nil, errWindowsRelayCapacityProof
	}
	commandDigest, digestErr := windowsRelayCapacityCommandDigest(command)
	if digestErr != nil || windowsRelayCapacityRecordString(last, "commandDigest") != commandDigest {
		return nil, errWindowsRelayCapacityProof
	}
	currentFloor, err := windowsRelayCapacityProveFloorAncestor(floor, binding.Project,
		binding.RelayID, binding.Generation, anchor)
	minimum, minimumOK := windowsRelayCapacityRecordDecimal(
		windowsRelayCapacityRecordString(policy, "minimumRelayCapacityProtocol"), true)
	if err != nil || !minimumOK || uint64(currentFloor.MinimumProtocol) < minimum ||
		currentFloor.Authority.Committed.Digest != windowsRelayCapacityRecordString(command, "hostAuthorityHead") {
		return nil, errWindowsRelayCapacityProof
	}
	var observation struct {
		WireVersion   string          `json:"wireVersion"`
		Schema        string          `json:"schema"`
		BrokerBudgets json.RawMessage `json:"brokerBudgets"`
		F             struct {
			Revision  string `json:"revision"`
			Operation string `json:"operation"`
			Digest    string `json:"digest"`
		} `json:"f"`
	}
	plan, planOK := policy["operatorPlan"].(map[string]any)
	if json.Unmarshal(observed, &observation) != nil || observation.WireVersion != "3" ||
		!planOK || !validWindowsRelayCapacityBrokerBudgets(observation.BrokerBudgets) ||
		windowsRelayCapacityRecordDigest("pawtalk/relay-capacity/broker-budget/v1",
			observation.BrokerBudgets) != windowsRelayCapacityRecordString(plan, "brokerBudgetDigest") ||
		observation.F.Revision != strconv.FormatUint(currentFloor.Authority.Committed.Revision, 10) ||
		observation.F.Operation != currentFloor.Authority.Committed.Operation ||
		observation.F.Digest != currentFloor.Authority.Committed.Digest {
		return nil, errWindowsRelayCapacityProof
	}
	if phase == "OPEN_INTENT" && revision == 1 {
		if observation.Schema != "EMPTY" ||
			windowsRelayCapacityRecordString(last, "observedServerRevision") != "0" ||
			windowsRelayCapacityRecordString(last, "observedServerDigest") != windowsRelayCapacityZeroDigest {
			return nil, errWindowsRelayCapacityProof
		}
	} else {
		if observation.Schema != "POPULATED" {
			return nil, errWindowsRelayCapacityProof
		}
		server := windowsRelayCapacityParsePopulatedSnapshot(observed, binding, 0, time.Time{})
		if server == nil {
			return nil, errWindowsRelayCapacityProof
		}
		expectedCommand, expectedRevision, expectedDigest := command,
			windowsRelayCapacityRecordString(command, "commandRevision"), commandDigest
		expectedProjection := projection
		if phase == "OPEN_INTENT" {
			var previous map[string]any
			for index := len(records) - 2; index >= 0; index-- {
				if windowsRelayCapacityRecordString(records[index], "phase") == "OPEN_CONFIRMED" {
					previous = records[index]
					break
				}
			}
			if previous == nil || revision < 2 {
				return nil, errWindowsRelayCapacityProof
			}
			expectedCommand, ok = previous["command"].(map[string]any)
			if !ok || windowsRelayCapacityRecordString(expectedCommand, "capacityRevision") !=
				strconv.FormatUint(revision-1, 10) {
				return nil, errWindowsRelayCapacityProof
			}
			expectedRevision = windowsRelayCapacityRecordString(expectedCommand, "commandRevision")
			expectedDigest = windowsRelayCapacityRecordString(previous, "commandDigest")
			if windowsRelayCapacityRecordString(last, "observedServerRevision") != expectedRevision ||
				windowsRelayCapacityRecordString(last, "observedServerDigest") != expectedDigest {
				return nil, errWindowsRelayCapacityProof
			}
			priorPolicy, priorErr := decode(lists[0][revision-2])
			priorHead, headErr := decode(lists[1][revision-2])
			if priorErr != nil || headErr != nil {
				return nil, errWindowsRelayCapacityProof
			}
			expectedProjection, err = windowsRelayCapacityProjection(priorPolicy, priorHead, policyJournal.key)
			if err != nil {
				return nil, errWindowsRelayCapacityProof
			}
		}
		if !server.matchesStoredCommand(expectedCommand, expectedRevision, expectedDigest) ||
			!windowsRelayCapacityMatchesProjection(server.s, expectedProjection) {
			return nil, errWindowsRelayCapacityProof
		}
	}
	proof := map[string]any{"wireVersion": "1", "kind": "CAPACITY_PROOF",
		"requestNonce": requestNonce, "runtimeInstanceID": runtime,
		"sessionNonce": command["sessionNonce"], "commandRevision": command["commandRevision"],
		"operationID": command["operationID"], "commandDigest": commandDigest,
		"hostAuthorityID": policy["hostAuthorityID"], "authorityEpoch": policy["authorityEpoch"],
		"relayID": policy["relayID"], "relayGeneration": policy["relayGeneration"],
		"capacityRevision": policy["capacityRevision"], "policyDigest": policy["policyDigest"],
		"capacityHeadDigest": projection["capacityHeadDigest"],
		"previousHeadDigest": policy["previousHeadDigest"], "witnessDigest": witnessDigest,
		"minimumRelayCapacityProtocol": policy["minimumRelayCapacityProtocol"],
		"anchorFRevision":              anchor["anchorFRevision"], "anchorFOperation": anchor["anchorFOperation"],
		"anchorFHead":       anchor["anchorFHead"],
		"currentFRevision":  strconv.FormatUint(currentFloor.Authority.Committed.Revision, 10),
		"currentFOperation": currentFloor.Authority.Committed.Operation,
		"currentFHead":      currentFloor.Authority.Committed.Digest,
		"limits":            policy["limits"], "issuedAtMS": strconv.FormatUint(nowMS, 10),
		"expiresAtMS": strconv.FormatUint(nowMS+5000, 10)}
	raw, err := json.Marshal(proof)
	if err != nil || len(raw) > windowsRelayCapacityProofLimit {
		return nil, errWindowsRelayCapacityProof
	}
	return proof, nil
}
