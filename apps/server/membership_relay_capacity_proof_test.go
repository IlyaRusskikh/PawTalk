package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func testRelayCapacityProofContent(t *testing.T) (map[string]any, *relayCapacityCommand, string, []byte) {
	t.Helper()
	key, rawPolicy, rawHead, rawWitness, commandMap, expected := testRelayCapacityCommandFixture(t)
	policy, err := decodeRelayCapacityRecord(rawPolicy)
	if err != nil {
		t.Fatal(err)
	}
	head, err := decodeRelayCapacityRecord(rawHead)
	if err != nil {
		t.Fatal(err)
	}
	witness, err := decodeRelayCapacityRecord(rawWitness)
	if err != nil {
		t.Fatal(err)
	}
	commandRaw, _ := json.Marshal(commandMap)
	command, projection, err := verifyRelayCapacityCommandOffline(commandRaw, rawPolicy, rawHead, rawWitness, key, expected)
	if err != nil {
		t.Fatal(err)
	}
	headDigest, err := verifyRelayCapacityHead(head, policy, key)
	if err != nil {
		t.Fatal(err)
	}
	witnessPayload, _ := relayCapacityPayload(witness, "witnessMAC")
	proof := map[string]any{
		"wireVersion": "1", "kind": "CAPACITY_PROOF", "requestNonce": strings.Repeat("a", 64),
		"runtimeInstanceID": commandMap["runtimeInstanceID"], "sessionNonce": commandMap["sessionNonce"],
		"commandRevision": commandMap["commandRevision"], "operationID": commandMap["operationID"],
		"commandDigest": command.digest, "hostAuthorityID": policy["hostAuthorityID"],
		"authorityEpoch": policy["authorityEpoch"], "relayID": policy["relayID"],
		"relayGeneration": policy["relayGeneration"], "capacityRevision": policy["capacityRevision"],
		"policyDigest": policy["policyDigest"], "capacityHeadDigest": headDigest,
		"previousHeadDigest":           policy["previousHeadDigest"],
		"witnessDigest":                relayCapacityDigest("pawtalk/relay-capacity/witness/v1", witnessPayload),
		"minimumRelayCapacityProtocol": "1", "anchorFRevision": "2",
		"anchorFOperation": strings.Repeat("b", 64), "anchorFHead": policy["authorityAnchor"],
		"currentFRevision": "3", "currentFOperation": strings.Repeat("c", 64),
		"currentFHead": commandMap["hostAuthorityHead"], "limits": policy["limits"],
		"issuedAtMS": "10000", "expiresAtMS": "15000",
	}
	return proof, command, strings.Repeat("a", 64), projection
}

func TestRelayCapacityProofContentBoundsAndLinks(t *testing.T) {
	proof, command, nonce, projection := testRelayCapacityProofContent(t)
	encode := func(value map[string]any) []byte { raw, _ := json.Marshal(value); return raw }
	if parsed, err := decodeRelayCapacityProofContent(encode(proof), command, nonce, nil, 12000); err != nil ||
		parsed == nil || parsed.limits["maxProfiles"] != "50" {
		t.Fatalf("valid first proof content: %v", err)
	}
	if _, err := decodeRelayCapacityProofContent(encode(proof), command, nonce, projection, 12000); err != nil {
		t.Fatalf("same-revision proof content: %v", err)
	}
	for name, mutate := range map[string]func(map[string]any){
		"request nonce":  func(p map[string]any) { p["requestNonce"] = strings.Repeat("d", 64) },
		"runtime":        func(p map[string]any) { p["runtimeInstanceID"] = strings.Repeat("d", 64) },
		"command digest": func(p map[string]any) { p["commandDigest"] = strings.Repeat("d", 64) },
		"head":           func(p map[string]any) { p["currentFHead"] = strings.Repeat("d", 64) },
		"policy":         func(p map[string]any) { p["policyDigest"] = strings.Repeat("d", 64) },
		"future":         func(p map[string]any) { p["issuedAtMS"] = "12001" },
		"expired":        func(p map[string]any) { p["expiresAtMS"] = "12000" },
		"long lease":     func(p map[string]any) { p["expiresAtMS"] = "15001" },
		"older F":        func(p map[string]any) { p["currentFRevision"] = "1" },
		"same F fork": func(p map[string]any) {
			p["currentFRevision"] = "2"
			p["currentFOperation"] = strings.Repeat("d", 64)
		},
		"unknown": func(p map[string]any) { p["extra"] = "value" },
		"bad limit": func(p map[string]any) {
			limits := make(map[string]any)
			for k, v := range p["limits"].(map[string]any) {
				limits[k] = v
			}
			limits["maxProfiles"] = "0"
			p["limits"] = limits
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := make(map[string]any, len(proof))
			for k, v := range proof {
				changed[k] = v
			}
			mutate(changed)
			if _, err := decodeRelayCapacityProofContent(encode(changed), command, nonce, nil, 12000); err == nil {
				t.Fatal("unqualified proof content accepted")
			}
		})
	}
	duplicated := strings.Replace(string(encode(proof)), `"wireVersion":"1"`, `"wireVersion":"1","wireVersion":"1"`, 1)
	if _, err := decodeRelayCapacityProofContent([]byte(duplicated), command, nonce, nil, 12000); err == nil {
		t.Fatal("duplicate JSON field accepted")
	}
	changed := make(map[string]any, len(proof))
	for k, v := range proof {
		changed[k] = v
	}
	changed["previousHeadDigest"] = strings.Repeat("d", 64)
	if _, err := decodeRelayCapacityProofContent(encode(changed), command, nonce, nil, 12000); err == nil {
		t.Fatal("genesis claimed a previous capacity head")
	}
	changed = make(map[string]any, len(proof))
	for k, v := range proof {
		changed[k] = v
	}
	changed["capacityHeadDigest"] = strings.Repeat("d", 64)
	if _, err := decodeRelayCapacityProofContent(encode(changed), command, nonce, projection, 12000); err == nil {
		t.Fatal("same-revision proof changed the Server head")
	}
	prior, err := decodeRelayCapacityProjection(projection)
	if err != nil {
		t.Fatal(err)
	}
	prior["authorityEpoch"] = strings.Repeat("d", 64)
	foreignPrior := encode(prior)
	if _, err := decodeRelayCapacityProofContent(encode(proof), command, nonce, foreignPrior, 12000); err == nil {
		t.Fatal("foreign Server projection was adopted")
	}
}
