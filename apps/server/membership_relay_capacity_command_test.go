package main

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func testRelayCapacityCommandFixture(t *testing.T) ([32]byte, []byte, []byte, []byte, map[string]any, relayCapacityCommandExpectation) {
	t.Helper()
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	policy := map[string]any{
		"schemaVersion": "1", "hostAuthorityID": strings.Repeat("1", 64),
		"authorityEpoch": strings.Repeat("2", 64), "authorityAnchor": strings.Repeat("3", 64),
		"relayID": strings.Repeat("4", 64), "relayGeneration": strings.Repeat("5", 64),
		"capacityRevision": "1", "previousHeadDigest": relayCapacityZeroDigest,
		"operationID": strings.Repeat("6", 64), "minimumRelayCapacityProtocol": "1",
		"limits": map[string]any{"maxProfiles": "50", "maxConnections": "25", "maxAttachmentBytes": "2000000000",
			"maxQueuedBytes": "128000000", "messageTTLMs": "1209600000"},
	}
	policyPayload, _ := relayCapacityPayload(policy)
	policy["policyDigest"] = relayCapacityDigest("pawtalk/relay-capacity/policy/v1", policyPayload)
	policy["policyMAC"] = hex.EncodeToString(relayCapacityMAC(key, "pawtalk/relay-capacity/policy/v1", policyPayload))
	head := map[string]any{}
	for _, field := range relayCapacityPolicyFields {
		if field != "limits" && field != "policyMAC" {
			head[field] = policy[field]
		}
	}
	headPayload, _ := relayCapacityPayload(head)
	head["headMAC"] = hex.EncodeToString(relayCapacityMAC(key, "pawtalk/relay-capacity/head/v1", headPayload))
	headDigest, err := verifyRelayCapacityHead(head, policy, key)
	if err != nil {
		t.Fatal(err)
	}
	witness := map[string]any{"schemaVersion": "1", "hostAuthorityID": policy["hostAuthorityID"],
		"authorityEpoch": policy["authorityEpoch"], "relayID": policy["relayID"],
		"relayGeneration": policy["relayGeneration"], "highestCapacityRevision": "1",
		"policyDigest": policy["policyDigest"], "capacityHeadDigest": headDigest,
		"previousWitnessDigest": relayCapacityZeroDigest, "operationID": policy["operationID"],
		"minimumRelayCapacityProtocol": "1"}
	witnessPayload, _ := relayCapacityPayload(witness)
	witness["witnessMAC"] = hex.EncodeToString(relayCapacityMAC(key, "pawtalk/relay-capacity/witness/v1", witnessPayload))
	command := map[string]any{"wireVersion": "1", "commandRevision": "7", "operationID": strings.Repeat("7", 64),
		"desiredState": "OPEN", "hostAuthorityID": policy["hostAuthorityID"],
		"authorityEpoch": policy["authorityEpoch"], "hostAuthorityHead": policy["authorityAnchor"],
		"relayID": policy["relayID"], "relayGeneration": policy["relayGeneration"],
		"capacityRevision": policy["capacityRevision"], "policyDigest": policy["policyDigest"],
		"runtimeInstanceID": strings.Repeat("8", 64), "sessionNonce": strings.Repeat("9", 64)}
	policyRaw, _ := json.Marshal(policy)
	headRaw, _ := json.Marshal(head)
	witnessRaw, _ := json.Marshal(witness)
	return key, policyRaw, headRaw, witnessRaw, command, relayCapacityCommandExpectation{
		hostAuthorityHead: strings.Repeat("3", 64), runtimeInstanceID: strings.Repeat("8", 64),
		sessionNonce: strings.Repeat("9", 64),
	}
}

func TestRelayCapacityCommandQualificationAndProjection(t *testing.T) {
	key, policy, head, witness, command, expected := testRelayCapacityCommandFixture(t)
	raw, _ := json.Marshal(command)
	qualified, projection, err := verifyRelayCapacityCommandOffline(raw, policy, head, witness, key, expected)
	if err != nil || qualified.revision != 7 || qualified.digest != relayCapacityDigest(relayCapacityCommandDomain, raw) {
		t.Fatalf("qualified command: %v", err)
	}
	if _, err := decodeRelayCapacityProjection(projection); err != nil {
		t.Fatal(err)
	}
	expected.previous, expected.projection = qualified, projection
	if _, _, err := verifyRelayCapacityCommandOffline(raw, policy, head, witness, key, expected); err != nil {
		t.Fatalf("exact replay: %v", err)
	}
	for name, changed := range map[string]string{
		"operation": "operationID", "action": "desiredState", "nonce": "sessionNonce",
		"runtime": "runtimeInstanceID", "head": "hostAuthorityHead", "policy": "policyDigest",
	} {
		mutated := make(map[string]any, len(command))
		for field, value := range command {
			mutated[field] = value
		}
		if changed == "desiredState" {
			mutated[changed] = "DRAIN"
		} else {
			mutated[changed] = strings.Repeat("a", 64)
		}
		changedRaw, _ := json.Marshal(mutated)
		if _, _, err := verifyRelayCapacityCommandOffline(changedRaw, policy, head, witness, key, expected); err == nil {
			t.Errorf("accepted changed %s in same command revision", name)
		}
	}
	stale := make(map[string]any, len(command))
	for field, value := range command {
		stale[field] = value
	}
	stale["commandRevision"] = "6"
	staleRaw, _ := json.Marshal(stale)
	if _, _, err := verifyRelayCapacityCommandOffline(staleRaw, policy, head, witness, key, expected); err == nil {
		t.Fatal("accepted stale command revision")
	}
	newer := make(map[string]any, len(command))
	for field, value := range command {
		newer[field] = value
	}
	newer["commandRevision"] = "8"
	newer["operationID"] = strings.Repeat("a", 64)
	newer["desiredState"] = "DRAIN"
	newerRaw, _ := json.Marshal(newer)
	if _, _, err := verifyRelayCapacityCommandOffline(newerRaw, policy, head, witness, key, expected); err != nil {
		t.Fatalf("newer DRAIN with unchanged policy: %v", err)
	}
}

func TestRelayCapacityCommandCurrentHeadMayAdvancePastHistoricalCapacityAnchor(t *testing.T) {
	key, policy, head, witness, command, expected := testRelayCapacityCommandFixture(t)
	command["hostAuthorityHead"] = strings.Repeat("d", 64)
	expected.hostAuthorityHead = strings.Repeat("d", 64)
	raw, _ := json.Marshal(command)
	if _, _, err := verifyRelayCapacityCommandOffline(raw, policy, head, witness, key, expected); err != nil {
		t.Fatalf("current Host head changed after capacity commit: %v", err)
	}
	// This offline test does not prove that the historical H anchor belongs to
	// the live Host authority chain. A production Host attestation must do so.
}

func TestRelayCapacityCommandCrossLanguageVector(t *testing.T) {
	command := map[string]any{
		"wireVersion": "1", "commandRevision": "1", "operationID": strings.Repeat("3", 64),
		"desiredState": "DRAIN", "hostAuthorityID": strings.Repeat("4", 64),
		"authorityEpoch": strings.Repeat("5", 64), "hostAuthorityHead": strings.Repeat("6", 64),
		"relayID": strings.Repeat("7", 64), "relayGeneration": strings.Repeat("8", 64),
		"capacityRevision": "1", "policyDigest": strings.Repeat("9", 64),
		"runtimeInstanceID": strings.Repeat("1", 64), "sessionNonce": strings.Repeat("2", 64),
	}
	raw, _ := json.Marshal(command)
	decoded, err := decodeRelayCapacityCommand(raw)
	if err != nil || len(raw) != 837 || decoded.digest != "332adc3a11c4f3a36b3cc5a62024e4865ac874f0c7b80031529867c465199664" {
		t.Fatalf("Go C digest disagrees with Linux Manager vector: %v", err)
	}
}

func TestRelayCapacityCommandRejectsMalformedAndRollback(t *testing.T) {
	key, policy, head, witness, command, expected := testRelayCapacityCommandFixture(t)
	raw, _ := json.Marshal(command)
	for _, malformed := range [][]byte{
		[]byte(`{ "wireVersion":"1"}`), []byte(`{"wireVersion":"1","wireVersion":"1"}`),
		append([]byte(" "), raw...), []byte(strings.Repeat("x", relayCapacityCommandLimit+1)),
	} {
		if _, err := decodeRelayCapacityCommand(malformed); err == nil {
			t.Fatalf("accepted malformed command %q", malformed[:min(len(malformed), 40)])
		}
	}
	for field, value := range map[string]string{
		"wireVersion": "2", "commandRevision": "9007199254740992", "capacityRevision": "01",
		"operationID": relayCapacityZeroDigest, "desiredState": "RESUME",
	} {
		mutated := make(map[string]any, len(command))
		for name, original := range command {
			mutated[name] = original
		}
		mutated[field] = value
		mutatedRaw, _ := json.Marshal(mutated)
		if _, err := decodeRelayCapacityCommand(mutatedRaw); err == nil {
			t.Errorf("accepted invalid %s", field)
		}
	}
	badPolicy := append([]byte(nil), policy...)
	for i := range badPolicy {
		if badPolicy[i] == '5' {
			badPolicy[i] = '6'
			break
		}
	}
	if _, _, err := verifyRelayCapacityCommandOffline(raw, badPolicy, head, witness, key, expected); err == nil {
		t.Fatal("accepted modified Host policy")
	}
	if _, _, err := verifyRelayCapacityCommandOffline(raw, policy, head, witness, [32]byte{}, expected); err == nil {
		t.Fatal("accepted policy without Host MAC key")
	}
	_, projection, err := verifyRelayCapacityCommandOffline(raw, policy, head, witness, key, expected)
	if err != nil {
		t.Fatal(err)
	}
	prior, _ := decodeRelayCapacityProjection(projection)
	prior["capacityRevision"] = "2"
	priorRaw, _ := json.Marshal(prior)
	expected.projection = priorRaw
	if _, _, err := verifyRelayCapacityCommandOffline(raw, policy, head, witness, key, expected); err == nil {
		t.Fatal("accepted Host capacity rollback below Server projection")
	}
	prior["capacityRevision"] = "1"
	prior["capacityHeadDigest"] = strings.Repeat("b", 64)
	priorRaw, _ = json.Marshal(prior)
	expected.projection = priorRaw
	if _, _, err := verifyRelayCapacityCommandOffline(raw, policy, head, witness, key, expected); err == nil {
		t.Fatal("accepted same-revision divergent Host capacity head")
	}
}

func testAdvancedCapacityBundle(t *testing.T, key [32]byte, priorPolicy []byte, revision, predecessor string) ([]byte, []byte, []byte, string) {
	t.Helper()
	policy, err := decodeRelayCapacityRecord(priorPolicy)
	if err != nil {
		t.Fatal(err)
	}
	policy["capacityRevision"] = revision
	policy["previousHeadDigest"] = predecessor
	policy["operationID"] = strings.Repeat("a", 64)
	policyPayload, _ := relayCapacityPayload(policy, "policyDigest", "policyMAC")
	policy["policyDigest"] = relayCapacityDigest("pawtalk/relay-capacity/policy/v1", policyPayload)
	policy["policyMAC"] = hex.EncodeToString(relayCapacityMAC(key, "pawtalk/relay-capacity/policy/v1", policyPayload))
	head := map[string]any{}
	for _, field := range relayCapacityPolicyFields {
		if field != "limits" && field != "policyMAC" {
			head[field] = policy[field]
		}
	}
	headPayload, _ := relayCapacityPayload(head)
	head["headMAC"] = hex.EncodeToString(relayCapacityMAC(key, "pawtalk/relay-capacity/head/v1", headPayload))
	headDigest, err := verifyRelayCapacityHead(head, policy, key)
	if err != nil {
		t.Fatal(err)
	}
	witness := map[string]any{"schemaVersion": "1", "hostAuthorityID": policy["hostAuthorityID"],
		"authorityEpoch": policy["authorityEpoch"], "relayID": policy["relayID"],
		"relayGeneration": policy["relayGeneration"], "highestCapacityRevision": revision,
		"policyDigest": policy["policyDigest"], "capacityHeadDigest": headDigest,
		"previousWitnessDigest": relayCapacityZeroDigest, "operationID": policy["operationID"],
		"minimumRelayCapacityProtocol": "1"}
	witnessPayload, _ := relayCapacityPayload(witness)
	witness["witnessMAC"] = hex.EncodeToString(relayCapacityMAC(key, "pawtalk/relay-capacity/witness/v1", witnessPayload))
	policyRaw, _ := json.Marshal(policy)
	headRaw, _ := json.Marshal(head)
	witnessRaw, _ := json.Marshal(witness)
	return policyRaw, headRaw, witnessRaw, policy["policyDigest"].(string)
}

func TestRelayCapacityProjectionRequiresAdjacentHead(t *testing.T) {
	key, policy, head, witness, command, expected := testRelayCapacityCommandFixture(t)
	raw, _ := json.Marshal(command)
	first, projection, err := verifyRelayCapacityCommandOffline(raw, policy, head, witness, key, expected)
	if err != nil {
		t.Fatal(err)
	}
	prior, _ := decodeRelayCapacityProjection(projection)
	expected.previous, expected.projection = first, projection
	advance := func(revision, predecessor string) error {
		newPolicy, newHead, newWitness, digest := testAdvancedCapacityBundle(t, key, policy, revision, predecessor)
		changed := make(map[string]any, len(command))
		for field, value := range command {
			changed[field] = value
		}
		changed["commandRevision"], changed["operationID"] = "8", strings.Repeat("b", 64)
		changed["capacityRevision"], changed["policyDigest"] = revision, digest
		changedRaw, _ := json.Marshal(changed)
		_, _, err := verifyRelayCapacityCommandOffline(changedRaw, newPolicy, newHead, newWitness, key, expected)
		return err
	}
	if err := advance("2", prior["capacityHeadDigest"].(string)); err != nil {
		t.Fatalf("adjacent Host policy: %v", err)
	}
	if err := advance("2", strings.Repeat("c", 64)); err == nil {
		t.Fatal("accepted adjacent Host policy with different predecessor")
	}
	if err := advance("3", prior["capacityHeadDigest"].(string)); err == nil {
		t.Fatal("accepted Host policy gap without complete chain proof")
	}
	expected.projection = nil
	if err := advance("2", prior["capacityHeadDigest"].(string)); err == nil {
		t.Fatal("adopted non-genesis Host policy without Server projection")
	}
}
