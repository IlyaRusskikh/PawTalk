//go:build windows

package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestWindowsRelayTypingOperatorPlanV3IsSeparateAndBounded(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	policy, _, _ := testWindowsRelayCapacityV2Records(t, key, false)
	plan := policy["operatorPlan"].(map[string]any)
	limits, err := windowsRelayCapacityVerifyLimits(policy["limits"].(map[string]any))
	if err != nil {
		t.Fatal(err)
	}
	plan["typing"] = map[string]any{"typingEnabled": "1", "maxWaiters": "2", "maxConnections": "3"}
	if windowsRelayCapacityValidateOperatorPlan(plan, limits) != nil ||
		windowsRelayCapacityOperatorPlanDomain(plan) != "pawtalk/relay-capacity/operator-plan/v3" {
		t.Fatal("valid typing plan rejected")
	}
	planRaw, _ := json.Marshal(plan)
	if got := windowsRelayCapacityRecordDigest(windowsRelayCapacityOperatorPlanDomain(plan), planRaw); got != "1470a90ee371f4e08e946e1405849c26804e69f2df94d9dbc0ac5da7fa0ac9c4" {
		t.Fatalf("typing plan differs from Linux reference: %s", got)
	}
	policy["operatorPlanDigest"] = windowsRelayCapacityRecordDigest(windowsRelayCapacityOperatorPlanDomain(plan), planRaw)
	payload, _ := windowsRelayCapacityRecordPayload(policy, "policyDigest", "policyMAC")
	policy["policyDigest"] = windowsRelayCapacityRecordDigest("pawtalk/relay-capacity/policy/v2", payload)
	policy["policyMAC"] = windowsRelayCapacityRecordMAC(key, "pawtalk/relay-capacity/policy/v2", payload)
	if windowsRelayCapacityVerifyPolicy(policy, key) != nil {
		t.Fatal("v2 Host policy with separately signed typing plan rejected")
	}
	plan["typing"] = map[string]any{"typingEnabled": "1", "maxWaiters": "2", "maxConnections": "2"}
	if windowsRelayCapacityValidateOperatorPlan(plan, limits) == nil {
		t.Fatal("accepted typing plan without short-request slot")
	}
	plan["typing"] = map[string]any{"typingEnabled": "0", "maxWaiters": "0", "maxConnections": "0"}
	if windowsRelayCapacityValidateOperatorPlan(plan, limits) != nil {
		t.Fatal("disabled typing plan rejected")
	}
}

func TestWindowsRelayPreacceptOperatorPlanV4IsSeparateAndBounded(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	policy, _, _ := testWindowsRelayCapacityV2Records(t, key, false)
	plan := policy["operatorPlan"].(map[string]any)
	limits, err := windowsRelayCapacityVerifyLimits(policy["limits"].(map[string]any))
	if err != nil {
		t.Fatal(err)
	}
	plan["preaccept"] = map[string]any{"maxCapabilities": "2", "maxRetainedEvents": "4",
		"maxEventsPerCapability": "2", "maxEnvelopeBytes": "4096",
		"maxReservedBytes": "8192", "maxTTLms": "60000"}
	if windowsRelayCapacityValidateOperatorPlan(plan, limits) != nil ||
		windowsRelayCapacityOperatorPlanDomain(plan) != "pawtalk/relay-capacity/operator-plan/v4" {
		t.Fatal("valid preaccept plan rejected")
	}
	planRaw, _ := json.Marshal(plan)
	policy["operatorPlanDigest"] = windowsRelayCapacityRecordDigest(windowsRelayCapacityOperatorPlanDomain(plan), planRaw)
	payload, _ := windowsRelayCapacityRecordPayload(policy, "policyDigest", "policyMAC")
	policy["policyDigest"] = windowsRelayCapacityRecordDigest("pawtalk/relay-capacity/policy/v2", payload)
	policy["policyMAC"] = windowsRelayCapacityRecordMAC(key, "pawtalk/relay-capacity/policy/v2", payload)
	if windowsRelayCapacityVerifyPolicy(policy, key) != nil {
		t.Fatal("signed preaccept plan rejected")
	}
	plan["preaccept"].(map[string]any)["maxReservedBytes"] = "128000001"
	if windowsRelayCapacityValidateOperatorPlan(plan, limits) == nil || windowsRelayCapacityVerifyPolicy(policy, key) == nil {
		t.Fatal("unbounded or modified preaccept plan accepted")
	}
}

func testWindowsRelayCapacityV2Records(t *testing.T, key [32]byte, crossLanguage bool) (map[string]any, map[string]any, map[string]any) {
	t.Helper()
	plan := map[string]any{
		"admission":          map[string]any{"reservedMembers": "50", "activePerProfile": "2", "activePerIssuer": "10", "storedRecords": "100", "grantMaxLifetimeMs": "1209600000"},
		"sessions":           map[string]any{"maxPending": "25", "maxInFlight": "25"},
		"attachments":        map[string]any{"maxFileBytes": "2000000000", "maxSenderReservedBytes": "200000000", "maxReservations": "25", "maxRetainedReservations": "25", "maxSenderReservations": "5", "maxSenderRetained": "5"},
		"friendRequest":      map[string]any{"maxEnvelopeBytes": "4096", "maxReservedBytes": "4000000", "maxReservations": "100", "maxRetainedReservations": "100", "maxTTLms": "1209600000", "resolutions": "1", "maxStoredCodes": "100", "maxUsesPerCode": "10", "codeMaxLifetimeMs": "1209600000"},
		"signalPreKeys":      map[string]any{"maxTotal": "100", "maxPerDevice": "20"},
		"directConsent":      map[string]any{"maxOffers": "100", "maxPairs": "100", "challengeTTLms": "60000", "maxLeaseMs": "120000", "policyDigest": strings.Repeat("b", 64), "siblingMaxCollections": "10", "siblingCollectionTTLms": "60000", "readReceiptCapability": "1", "standbyCapability": "1", "fileGalleryCapability": "1"},
		"rosterPublication":  map[string]any{"maxWindowMs": "60000", "maxStoredProfiles": "50"},
		"enrollment":         map[string]any{"intentTTLms": "60000", "grantTTLms": "120000", "maxPending": "25", "maxPerSession": "5"},
		"checkpoint":         map[string]any{"maxAttachments": "25", "maxBrokerBytes": "128000000", "retainUntilRelease": "1"},
		"pressure":           map[string]any{"cpuHigh": "90", "cpuLow": "70", "memoryHigh": "90", "memoryLow": "70", "diskLowBytes": "1000000", "diskHighBytes": "2000000", "intervalMs": "1000"},
		"intakeControl":      map[string]any{"maxResponseBytes": "4096"},
		"grantInactivity":    map[string]any{"idleMs": "60000", "drainMs": "120000", "trackGrantActivity": "1"},
		"brokerBudgetDigest": "18e6f341a383aae6718e02c269f8e17cde8e266fe8655b270acc2b28f2dcac95",
	}
	limits := map[string]any{"maxProfiles": "50", "maxConnections": "25", "maxAttachmentBytes": "2000000000", "maxQueuedBytes": "128000000", "messageTTLMs": "1209600000"}
	validated, err := windowsRelayCapacityVerifyLimits(limits)
	if err != nil || windowsRelayCapacityValidateOperatorPlan(plan, validated) != nil {
		t.Fatalf("reference v2 plan rejected: %v", err)
	}
	planRaw, _ := json.Marshal(plan)
	planDigest := windowsRelayCapacityRecordDigest("pawtalk/relay-capacity/operator-plan/v1", planRaw)
	if planDigest != "15e15227bff94b6639e510a3a4e549308747100e2511957eb0f8800e501f6f7d" {
		t.Fatal("operator plan differs from Linux reference")
	}
	policy := map[string]any{"schemaVersion": "2", "hostAuthorityID": strings.Repeat("1", 64),
		"authorityEpoch": strings.Repeat("2", 64), "authorityAnchor": strings.Repeat("3", 64),
		"relayID": strings.Repeat("4", 64), "relayGeneration": strings.Repeat("5", 64),
		"capacityRevision": "1", "previousHeadDigest": windowsRelayCapacityZeroDigest,
		"operationID": strings.Repeat("6", 64), "minimumRelayCapacityProtocol": "2",
		"limits": limits, "operatorPlan": plan, "operatorPlanDigest": planDigest}
	payload, _ := json.Marshal(policy)
	policy["policyDigest"] = windowsRelayCapacityRecordDigest("pawtalk/relay-capacity/policy/v2", payload)
	policy["policyMAC"] = windowsRelayCapacityRecordMAC(key, "pawtalk/relay-capacity/policy/v2", payload)
	if windowsRelayCapacityVerifyPolicy(policy, key) != nil || crossLanguage &&
		(policy["policyDigest"] != "87b6512a93a4bc175fb670fb92473a746ce053c030e8fba455e7ff94471f7a77" ||
			policy["policyMAC"] != "71c0d43af01bfe44e9865c995503202db8f199cef8862de832d540dd894145eb") {
		t.Fatal("v2 policy differs from Linux reference")
	}
	head, err := windowsRelayCapacityMakeHead(policy, key)
	if err != nil {
		t.Fatal(err)
	}
	headDigest, err := windowsRelayCapacityVerifyHead(head, policy, key)
	if err != nil || crossLanguage && (headDigest != "901037a0a6a66ad671986e1e5f560ddd0e53e9ab41bc41c45192ddda34776e2f" ||
		head["headMAC"] != "58f8a6edbd5d6c70b393bd98194fd78ab04478cb664c960779cbb71dfba8b4c2") {
		t.Fatalf("v2 head differs from Linux reference: %v", err)
	}
	witness := map[string]any{"schemaVersion": "2", "hostAuthorityID": policy["hostAuthorityID"],
		"authorityEpoch": policy["authorityEpoch"], "relayID": policy["relayID"],
		"relayGeneration": policy["relayGeneration"], "highestCapacityRevision": "1",
		"policyDigest": policy["policyDigest"], "capacityHeadDigest": headDigest,
		"previousWitnessDigest": windowsRelayCapacityZeroDigest, "operationID": policy["operationID"],
		"minimumRelayCapacityProtocol": "2"}
	witnessRaw, _ := json.Marshal(witness)
	witness["witnessMAC"] = windowsRelayCapacityRecordMAC(key, "pawtalk/relay-capacity/witness/v2", witnessRaw)
	digest, err := windowsRelayCapacityVerifyWitness(witness, head, policy, key)
	if err != nil || crossLanguage && (digest != "26ec18087fc7e753d0a2b7ce708af30a5c97d0774c5bab3c5a467cd1f7fda5be" ||
		witness["witnessMAC"] != "419d040c40b0f1bbce71fb780e9ce15e300cdc9eb05fb5199ea63a5a67fcb589") {
		t.Fatalf("v2 witness differs from Linux reference: %v", err)
	}
	return policy, head, witness
}

func TestWindowsRelayCapacityV2RecordCrossLanguageVector(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	policy, head, witness := testWindowsRelayCapacityV2Records(t, key, true)
	anchor, err := windowsRelayCapacityMakeAnchor(policy, "1", strings.Repeat("7", 64),
		strings.Repeat("3", 64), windowsRelayCapacityZeroDigest, key)
	if err != nil || windowsRelayCapacityVerifyAnchor(anchor, policy, key) != nil ||
		anchor["anchorDigest"] != "d2e9e0e84324c4ed4f30054b2dbd8d54c636ec949c9c019cebf2539b68882099" ||
		anchor["anchorMAC"] != "2ef96cc06330c5d27d7f247f4c527bcea9f0e60e000fd0f86b3a659715d589be" {
		t.Fatalf("v2 F anchor differs from Linux reference: %v", err)
	}
	badAnchor := make(map[string]any, len(anchor))
	for k, v := range anchor {
		badAnchor[k] = v
	}
	badAnchor["anchorFHead"] = strings.Repeat("8", 64)
	if windowsRelayCapacityVerifyAnchor(badAnchor, policy, key) == nil {
		t.Fatal("foreign F head retained anchor authority")
	}
	for name, mutate := range map[string]func(map[string]any){
		"unknown field": func(p map[string]any) { p["extra"] = "1" },
		"wrong limit":   func(p map[string]any) { p["limits"].(map[string]any)["maxProfiles"] = "51" },
		"wrong plan": func(p map[string]any) {
			p["operatorPlan"].(map[string]any)["brokerBudgetDigest"] = strings.Repeat("a", 64)
		},
		"downgrade": func(p map[string]any) { p["minimumRelayCapacityProtocol"] = "1" },
	} {
		cloneRaw, _ := json.Marshal(policy)
		var clone map[string]any
		_ = json.Unmarshal(cloneRaw, &clone)
		mutate(clone)
		if windowsRelayCapacityVerifyPolicy(clone, key) == nil {
			t.Errorf("%s retained Host authority", name)
		}
	}
	badHead := make(map[string]any, len(head))
	for k, v := range head {
		badHead[k] = v
	}
	badHead["policyDigest"] = strings.Repeat("a", 64)
	if _, err := windowsRelayCapacityVerifyHead(badHead, policy, key); err == nil {
		t.Fatal("head accepted a foreign policy")
	}
	badWitness := make(map[string]any, len(witness))
	for k, v := range witness {
		badWitness[k] = v
	}
	badWitness["capacityHeadDigest"] = strings.Repeat("a", 64)
	if _, err := windowsRelayCapacityVerifyWitness(badWitness, head, policy, key); err == nil {
		t.Fatal("witness accepted a foreign head")
	}
	limits, _ := windowsRelayCapacityVerifyLimits(policy["limits"].(map[string]any))
	for name, mutate := range map[string]func(map[string]any){
		"unbounded members":  func(p map[string]any) { p["admission"].(map[string]any)["reservedMembers"] = "51" },
		"invalid flag":       func(p map[string]any) { p["checkpoint"].(map[string]any)["retainUntilRelease"] = "2" },
		"missing inactivity": func(p map[string]any) { p["grantInactivity"].(map[string]any)["trackGrantActivity"] = "0" },
		"inverted pressure":  func(p map[string]any) { p["pressure"].(map[string]any)["cpuLow"] = "90" },
		"oversized file":     func(p map[string]any) { p["attachments"].(map[string]any)["maxFileBytes"] = "2000000001" },
		"long retention":     func(p map[string]any) { p["friendRequest"].(map[string]any)["maxTTLms"] = "2592000001" },
		"unknown field":      func(p map[string]any) { p["sessions"].(map[string]any)["unbounded"] = "1" },
		"missing section":    func(p map[string]any) { delete(p, "sessions") },
		"nested number":      func(p map[string]any) { p["sessions"].(map[string]any)["maxPending"] = 25 },
	} {
		raw, _ := json.Marshal(policy["operatorPlan"])
		var clone map[string]any
		_ = json.Unmarshal(raw, &clone)
		mutate(clone)
		if windowsRelayCapacityValidateOperatorPlan(clone, limits) == nil {
			t.Errorf("%s passed plan validation", name)
		}
	}
}

func TestWindowsRelayCapacityExplicitPreviewPlanKeepsLegacyPolicyClosed(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	legacy, legacyHead, legacyWitness := testWindowsRelayCapacityV2Records(t, key, false)
	oldRaw, _ := json.Marshal(legacy)
	var oldPolicy map[string]any
	if json.Unmarshal(oldRaw, &oldPolicy) != nil {
		t.Fatal("legacy policy copy failed")
	}
	oldHeadDigest, err := windowsRelayCapacityVerifyHead(legacyHead, oldPolicy, key)
	if err != nil {
		t.Fatal(err)
	}
	oldWitnessDigest, err := windowsRelayCapacityVerifyWitness(legacyWitness, legacyHead, oldPolicy, key)
	if err != nil {
		t.Fatal(err)
	}
	plan := legacy["operatorPlan"].(map[string]any)
	limits := legacy["limits"].(map[string]any)
	validated, err := windowsRelayCapacityVerifyLimits(limits)
	if err != nil || windowsRelayCapacityOperatorPlanDomain(plan) != "pawtalk/relay-capacity/operator-plan/v1" {
		t.Fatalf("legacy plan changed: %v", err)
	}
	consent := plan["directConsent"].(map[string]any)
	consent["filePreviewCapability"] = "0"
	if windowsRelayCapacityExactFields(consent, windowsRelayCapacityPlanSections["directConsent"]) {
		t.Fatal("new preview plan fits the old exact Manager field set")
	}
	if windowsRelayCapacityOperatorPlanDomain(plan) != "pawtalk/relay-capacity/operator-plan/v2" ||
		windowsRelayCapacityValidateOperatorPlan(plan, validated) != nil {
		t.Fatal("explicit preview opt-out plan rejected")
	}
	consent["filePreviewCapability"] = "1"
	if windowsRelayCapacityValidateOperatorPlan(plan, validated) != nil {
		t.Fatal("explicit preview opt-in plan rejected")
	}
	if windowsRelayCapacityVerifyPolicy(legacy, key) == nil {
		t.Fatal("new preview leaf borrowed an old signed policy")
	}
	identity := windowsRelayCapacityIdentityRecord{HostAuthorityID: legacy["hostAuthorityID"].(string),
		AuthorityEpoch: legacy["authorityEpoch"].(string)}
	updated, err := windowsRelayCapacityMakePolicy(identity, legacy["relayID"].(string),
		legacy["relayGeneration"].(string), legacy["authorityAnchor"].(string),
		"2", oldHeadDigest, strings.Repeat("7", 64), limits, plan, key)
	if err != nil || windowsRelayCapacityVerifyPolicy(updated, key) != nil ||
		updated["schemaVersion"] != "2" || updated["operatorPlanDigest"] == legacy["operatorPlanDigest"] {
		t.Fatalf("explicit preview Host policy was not newly authenticated: %v", err)
	}
	if got := updated["operatorPlanDigest"]; got != "1d20b012c8f0822716b5c27a81dd8043327371b1304b53813155fc44c8a886bb" {
		t.Fatalf("preview plan digest differs from Linux Manager: %v", got)
	}
	delete(consent, "filePreviewCapability")
	if windowsRelayCapacityVerifyPolicy(updated, key) == nil {
		t.Fatal("missing preview leaf retained new signed policy")
	}
	consent["filePreviewCapability"] = "1"
	newHead, err := windowsRelayCapacityMakeHead(updated, key)
	if err != nil {
		t.Fatal(err)
	}
	newWitness, err := windowsRelayCapacityMakeWitness(updated, newHead, oldWitnessDigest, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := windowsRelayCapacityVerifyWitness(newWitness, legacyHead, oldPolicy, key); err == nil {
		t.Fatal("restored old head accepted under preview witness")
	}
	if _, err := windowsRelayCapacityVerifyWitness(legacyWitness, newHead, updated, key); err == nil {
		t.Fatal("restored old witness accepted under preview policy")
	}
	consent["fileGalleryCapability"] = "0"
	if windowsRelayCapacityVerifyPolicy(updated, key) == nil {
		t.Fatal("preview without gallery survived plan mutation")
	}
}

func TestWindowsRelayCapacityV1RecordCrossLanguageVector(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	policy, _, _ := testWindowsRelayCapacityV2Records(t, key, true)
	delete(policy, "operatorPlan")
	delete(policy, "operatorPlanDigest")
	delete(policy, "policyDigest")
	delete(policy, "policyMAC")
	policy["schemaVersion"] = "1"
	policy["minimumRelayCapacityProtocol"] = "1"
	payload, _ := json.Marshal(policy)
	policy["policyDigest"] = windowsRelayCapacityRecordDigest("pawtalk/relay-capacity/policy/v1", payload)
	policy["policyMAC"] = windowsRelayCapacityRecordMAC(key, "pawtalk/relay-capacity/policy/v1", payload)
	if policy["policyDigest"] != "f2861f1f4938fa7cfa06e27aa8cd30559788fc31fdd0c2c8a87daadb0b3de6f8" ||
		policy["policyMAC"] != "a75e08714e56a54ed3ec51d84bf6f67cd147ca8594680d667cf890762c833bf0" ||
		windowsRelayCapacityVerifyPolicy(policy, key) != nil {
		t.Fatal("v1 policy differs from Linux reference")
	}
	head, err := windowsRelayCapacityMakeHead(policy, key)
	if err != nil {
		t.Fatal(err)
	}
	headDigest, err := windowsRelayCapacityVerifyHead(head, policy, key)
	if err != nil || headDigest != "6cf4e06e1e9926f1435536c3f28c23f60d35df264e3d8fafd4405ba61cc0c8bc" ||
		head["headMAC"] != "f50f8acc769993ed4fef678c453ab7de71fb488d36f02cdce20cdf7823375510" {
		t.Fatalf("v1 head differs from Linux reference: %v", err)
	}
	witness := map[string]any{"schemaVersion": "1", "hostAuthorityID": policy["hostAuthorityID"],
		"authorityEpoch": policy["authorityEpoch"], "relayID": policy["relayID"],
		"relayGeneration": policy["relayGeneration"], "highestCapacityRevision": "1",
		"policyDigest": policy["policyDigest"], "capacityHeadDigest": headDigest,
		"previousWitnessDigest": windowsRelayCapacityZeroDigest, "operationID": policy["operationID"],
		"minimumRelayCapacityProtocol": "1"}
	witnessRaw, _ := json.Marshal(witness)
	witness["witnessMAC"] = windowsRelayCapacityRecordMAC(key, "pawtalk/relay-capacity/witness/v1", witnessRaw)
	digest, err := windowsRelayCapacityVerifyWitness(witness, head, policy, key)
	if err != nil || digest != "d2b0c7f4f6df2e435f69e724c5d45364984f8e4e88c570d454f17a0d770d4a6d" ||
		witness["witnessMAC"] != "e062848f7bfc3ce552f10b35edd650eb08e9cbe568e852e8ab21a55c5b16fb7b" {
		t.Fatalf("v1 witness differs from Linux reference: %v", err)
	}
}

func TestWindowsRelayCapacityV2StorageOrder(t *testing.T) {
	control, owner, lease, identity, schema := testWindowsRelayCapacityFirstSchema(t)
	record := windowsRelayCapacitySchemaRecord{RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), Operation: strings.Repeat("c", 64),
		Runtime: strings.Repeat("e", 64), Session: strings.Repeat("d", 64),
		FRevision: "1", FOperation: strings.Repeat("f", 64), FDigest: strings.Repeat("0", 64)}
	if err := schema.prepare(lease, record, func(windowsRelayCapacitySchemaRecord) bool { return true },
		func(windowsRelayCapacitySchemaRecord) bool { return true }); err != nil {
		t.Fatal(err)
	}
	_, prepared, err := schema.read()
	if err != nil || prepared == nil {
		t.Fatal(err)
	}
	if err := schema.confirm(lease, *prepared, func(windowsRelayCapacitySchemaRecord) bool { return true },
		func(windowsRelayCapacitySchemaRecord) bool { return true }); err != nil {
		t.Fatal(err)
	}
	j, err := initializeWindowsRelayCapacityPolicyJournal(lease, identity, schema, owner)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(j.key[:])
	if state, revision, err := j.storageState(); err != nil || state != "EMPTY" || revision != 0 {
		t.Fatalf("new journal state: %s %d %v", state, revision, err)
	}
	policy, head, witness := testWindowsRelayCapacityV2Records(t, j.key, false)
	anchor, err := windowsRelayCapacityMakeAnchor(policy, "1", strings.Repeat("7", 64),
		strings.Repeat("3", 64), windowsRelayCapacityZeroDigest, j.key)
	if err != nil {
		t.Fatal(err)
	}
	anchorRaw, _ := json.Marshal(anchor)
	if err := j.appendFrame(lease, "anchor", anchorRaw); err != nil {
		t.Fatal(err)
	}
	if state, _, err := j.storageState(); err != nil || state != "ANCHOR_PENDING" {
		t.Fatalf("unmatched F anchor must remain pending: %s %v", state, err)
	}
	for _, item := range []struct {
		kind, expected string
		record         map[string]any
	}{
		{"policy", "PENDING_POLICY", policy}, {"witness", "PENDING_HEAD", witness}, {"head", "READY", head},
	} {
		payload, _ := json.Marshal(item.record)
		if err := j.appendFrame(lease, item.kind, payload); err != nil {
			t.Fatal(err)
		}
		if state, revision, err := j.storageState(); err != nil || state != item.expected ||
			(item.expected == "READY" && revision != 1) {
			t.Fatalf("%s state: %s %d %v", item.kind, state, revision, err)
		}
		reopened, err := openWindowsRelayCapacityPolicyJournal(control, owner)
		if err != nil {
			t.Fatalf("%s pending state did not reopen: %v", item.kind, err)
		}
		clear(reopened.key[:])
	}
	if _, err := openWindowsRelayCapacityPolicyJournal(control, owner); err != nil {
		t.Fatalf("completed Host journals did not reopen: %v", err)
	}
	witnessPath, _ := windowsRelayCapacityJournalPath(control, "witness")
	if err := os.Truncate(witnessPath, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := j.storageState(); err == nil {
		t.Fatal("lost witness left Host policy ready")
	}
}
