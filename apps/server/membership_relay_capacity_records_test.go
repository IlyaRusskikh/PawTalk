package main

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

// Fixed against the independent Linux Manager EAR-23 codec. This proves wire
// agreement only; neither codec is connected to production Relay admission.
func TestRelayCapacityRecordCrossLanguageVector(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	policy := map[string]any{
		"schemaVersion": "1", "hostAuthorityID": strings.Repeat("1", 64),
		"authorityEpoch": strings.Repeat("2", 64), "authorityAnchor": strings.Repeat("3", 64), "relayID": strings.Repeat("4", 64),
		"relayGeneration": strings.Repeat("5", 64), "capacityRevision": "1",
		"previousHeadDigest": relayCapacityZeroDigest, "operationID": strings.Repeat("6", 64),
		"minimumRelayCapacityProtocol": "1",
		"limits": map[string]any{"maxProfiles": "50", "maxConnections": "25",
			"maxAttachmentBytes": "2000000000", "maxQueuedBytes": "128000000", "messageTTLMs": "1209600000"},
	}
	policyPayload, _ := relayCapacityPayload(policy)
	policy["policyDigest"] = relayCapacityDigest("pawtalk/relay-capacity/policy/v1", policyPayload)
	policy["policyMAC"] = hex.EncodeToString(relayCapacityMAC(key, "pawtalk/relay-capacity/policy/v1", policyPayload))
	if policy["policyDigest"] != "f2861f1f4938fa7cfa06e27aa8cd30559788fc31fdd0c2c8a87daadb0b3de6f8" ||
		policy["policyMAC"] != "a75e08714e56a54ed3ec51d84bf6f67cd147ca8594680d667cf890762c833bf0" {
		t.Fatal("Go policy disagrees with Linux Manager vector")
	}
	if err := verifyRelayCapacityPolicy(policy, key); err != nil {
		t.Fatal(err)
	}
	head := map[string]any{}
	for _, field := range relayCapacityPolicyFields {
		if field != "limits" && field != "policyMAC" {
			head[field] = policy[field]
		}
	}
	head["authorityAnchor"] = strings.Repeat("3", 64)
	headPayload, _ := relayCapacityPayload(head)
	head["headMAC"] = hex.EncodeToString(relayCapacityMAC(key, "pawtalk/relay-capacity/head/v1", headPayload))
	headDigest, err := verifyRelayCapacityHead(head, policy, key)
	if err != nil || headDigest != "6cf4e06e1e9926f1435536c3f28c23f60d35df264e3d8fafd4405ba61cc0c8bc" ||
		head["headMAC"] != "f50f8acc769993ed4fef678c453ab7de71fb488d36f02cdce20cdf7823375510" {
		t.Fatalf("Go head disagrees with Linux Manager vector: %v", err)
	}
	witness := map[string]any{"schemaVersion": "1", "hostAuthorityID": policy["hostAuthorityID"],
		"authorityEpoch": policy["authorityEpoch"], "relayID": policy["relayID"],
		"relayGeneration": policy["relayGeneration"], "highestCapacityRevision": "1",
		"policyDigest": policy["policyDigest"], "capacityHeadDigest": headDigest,
		"previousWitnessDigest": relayCapacityZeroDigest, "operationID": policy["operationID"],
		"minimumRelayCapacityProtocol": "1"}
	witnessPayload, _ := relayCapacityPayload(witness)
	witness["witnessMAC"] = hex.EncodeToString(relayCapacityMAC(key, "pawtalk/relay-capacity/witness/v1", witnessPayload))
	if relayCapacityDigest("pawtalk/relay-capacity/witness/v1", witnessPayload) != "d2b0c7f4f6df2e435f69e724c5d45364984f8e4e88c570d454f17a0d770d4a6d" ||
		witness["witnessMAC"] != "e062848f7bfc3ce552f10b35edd650eb08e9cbe568e852e8ab21a55c5b16fb7b" ||
		verifyRelayCapacityWitness(witness, head, policy, key) != nil {
		t.Fatal("Go witness disagrees with Linux Manager vector")
	}
	policyRaw, _ := relayCapacityPayload(policy)
	if _, err := decodeRelayCapacityRecord(policyRaw); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{
		[]byte(`{"a":"1","a":"2"}`), []byte(`{ "a":"1"}`),
		[]byte(`{"b":"1","a":"2"}`), []byte(`{"a":1}`),
	} {
		if _, err := decodeRelayCapacityRecord(invalid); err == nil {
			t.Fatalf("accepted noncanonical record %q", invalid)
		}
	}
	bad := make(map[string]any, len(policy))
	for field, value := range policy {
		bad[field] = value
	}
	bad["limits"] = map[string]any{"maxProfiles": "51", "maxConnections": "25",
		"maxAttachmentBytes": "2000000000", "maxQueuedBytes": "128000000", "messageTTLMs": "1209600000"}
	if verifyRelayCapacityPolicy(bad, key) == nil {
		t.Fatal("altered limit retained authority")
	}
	if bytes.Equal(policyPayload, witnessPayload) {
		t.Fatal("record domains collapsed")
	}
}
