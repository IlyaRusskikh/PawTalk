//go:build windows

package main

import (
	"encoding/json"
	"strings"
	"testing"

	"pawtalk/manager-host/relayfloor"
)

func TestWindowsRelayCapacityFirstProofRequiresExactHostAndEmptyServer(t *testing.T) {
	h := func(value string) string { return strings.Repeat(value, 64) }
	lease, identity, schema, policy, owner := testWindowsRelayCapacityCommittedSchema(t)
	commands, err := initializeWindowsRelayCapacityCommandJournal(lease, identity, schema, policy, owner)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(commands.key[:])
	binding := windowsRelayWorkerBinding{Project: identity.record.Project, RelayID: h("a"),
		Generation: h("b"), RuntimeID: strings.Repeat("c", 32)}
	base, _, _ := testWindowsRelayCapacityV2Records(t, policy.key, false)
	limits := base["limits"].(map[string]any)
	plan := base["operatorPlan"].(map[string]any)
	budgets := map[string]any{"state": "PINNED", "device": map[string]any{
		"streamID": "PAWTALK_MAILBOX_" + h("a"), "maxRecords": "10", "maxBytes": "8192",
		"payloadOverheadBytes": "512", "markerBytes": "512"},
		"firstContact": map[string]any{"maxEnvelopeBytes": "32", "maxReservedBytes": "32",
			"maxReservations": "1", "maxRetainedReservations": "1", "resolutions": "1"}}
	budgetRaw, _ := json.Marshal(budgets)
	plan["brokerBudgetDigest"] = windowsRelayCapacityRecordDigest("pawtalk/relay-capacity/broker-budget/v1", budgetRaw)
	proposed, err := windowsRelayCapacityMakePolicy(identity.record, binding.RelayID,
		binding.Generation, h("3"), "1", windowsRelayCapacityZeroDigest, h("6"), limits, plan, policy.key)
	if err != nil {
		t.Fatal(err)
	}
	drain := testWindowsRelayCapacityCommand("DRAIN", "1")
	drain["hostAuthorityID"], drain["authorityEpoch"] = identity.record.HostAuthorityID, identity.record.AuthorityEpoch
	drain["policyDigest"] = proposed["policyDigest"]
	approve := func(string, map[string]any) bool { return true }
	if _, err := commands.appendLocked(lease, "DRAIN_INTENT", drain, "0", windowsRelayCapacityZeroDigest,
		func(map[string]any, string, string) bool { return true }, approve); err != nil {
		t.Fatal(err)
	}
	if _, err := commands.appendLocked(lease, "DRAINED", drain, "0", windowsRelayCapacityZeroDigest,
		nil, approve); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.commitAfterDrainedLocked(lease, identity, schema, binding.RelayID,
		binding.Generation, "1", h("7"), h("3"), h("6"), 0, limits, plan,
		func(string, string, string) bool { return true }, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if _, err := commands.appendLocked(lease, "POLICY_COMMITTED", drain, "0", windowsRelayCapacityZeroDigest,
		nil, approve); err != nil {
		t.Fatal(err)
	}
	open := testWindowsRelayCapacityCommand("OPEN", "2")
	open["hostAuthorityID"], open["authorityEpoch"] = identity.record.HostAuthorityID, identity.record.AuthorityEpoch
	open["policyDigest"], open["operationID"] = proposed["policyDigest"], h("9")
	if _, err := commands.appendLocked(lease, "OPEN_INTENT", open, "0", windowsRelayCapacityZeroDigest,
		nil, approve); err != nil {
		t.Fatal(err)
	}
	floorRecord := relayfloor.Floor{Schema: 2, Project: binding.Project, MinimumProtocol: 2,
		Authority: relayfloor.Authority{RelayID: binding.RelayID, Generation: binding.Generation,
			Committed: relayfloor.Head{Revision: 1, Operation: h("7"), Digest: h("3")}}}
	rawFloor, _ := json.Marshal(floorRecord)
	floor := windowsRelayFloorSnapshot{state: windowsRelayFloorClean, raw: rawFloor,
		records: []windowsRelayFloorLineageRecord{{Phase: "BASELINE", AfterRaw: rawFloor}}}
	observed := func(schema string, digest string) []byte {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"wireVersion": "3", "schema": schema,
			"f": map[string]string{"revision": "1", "operation": h("7"), "digest": digest},
			"s": nil, "c": nil, "brokerBudgets": budgets})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	proof, err := windowsRelayCapacityProofLocked(lease, floor, identity, policy, commands, binding,
		h("5"), observed("EMPTY", h("3")), h("e"), 12000)
	if err != nil || proof["kind"] != "CAPACITY_PROOF" || proof["commandRevision"] != "2" ||
		proof["currentFHead"] != h("3") || proof["minimumRelayCapacityProtocol"] != "2" {
		t.Fatalf("first exact Host proof unavailable: %v", err)
	}
	oldProtocol := floorRecord
	oldProtocol.MinimumProtocol = 1
	oldRaw, _ := json.Marshal(oldProtocol)
	oldFloor := windowsRelayFloorSnapshot{state: windowsRelayFloorClean, raw: oldRaw,
		records: []windowsRelayFloorLineageRecord{{Phase: "BASELINE", AfterRaw: oldRaw}}}
	if _, err := windowsRelayCapacityProofLocked(lease, oldFloor, identity, policy, commands,
		binding, h("5"), observed("EMPTY", h("3")), h("e"), 12000); err == nil {
		t.Fatal("obsolete Host recovery protocol produced an OPEN proof")
	}
	for name, changed := range map[string][]byte{
		"absent S/C schema": observed("ABSENT", h("3")),
		"foreign Server F":  observed("EMPTY", h("f")),
		"unbound v2 observation": []byte(`{"wireVersion":"2","schema":"EMPTY","f":{"revision":"1","operation":"` + h("7") +
			`","digest":"` + h("3") + `"},"s":null,"c":null}`),
	} {
		if _, err := windowsRelayCapacityProofLocked(lease, floor, identity, policy, commands,
			binding, h("5"), changed, h("e"), 12000); err == nil {
			t.Fatalf("%s produced an OPEN proof", name)
		}
	}
	budgets["device"].(map[string]any)["maxBytes"] = "8193"
	if _, err := windowsRelayCapacityProofLocked(lease, floor, identity, policy, commands,
		binding, h("5"), observed("EMPTY", h("3")), h("e"), 12000); err == nil {
		t.Fatal("changed broker budget received an OPEN proof")
	}
	foreign := floor
	foreign.raw = append([]byte{}, rawFloor...)
	foreign.records = []windowsRelayFloorLineageRecord{{Phase: "BASELINE", AfterRaw: rawFloor}}
	if _, err := windowsRelayCapacityProofLocked(lease, foreign, identity, policy, commands,
		binding, h("5"), observed("EMPTY", h("3")), windowsRelayCapacityZeroDigest, 12000); err == nil {
		t.Fatal("zero request nonce accepted")
	}
}
