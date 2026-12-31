//go:build windows

package main

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func testWindowsRelayV2BudgetPolicy() map[string]any {
	relayID, generation := strings.Repeat("a", 64), strings.Repeat("b", 64)
	v1 := windowsRelayV2Stream(relayID, generation, false)
	budget := func(stream, records, size string) map[string]any {
		return map[string]any{"streamID": stream, "maxRecords": records, "maxBytes": size,
			"payloadOverheadBytes": "10", "markerBytes": "8"}
	}
	return map[string]any{
		"previousV1": budget(v1, "12", "1200"), "nextV1": budget(v1, "12", "1200"),
		"v2":           budget(windowsRelayV2Stream(relayID, generation, true), "4", "400"),
		"mailboxBytes": "1600", "queueMaxReservations": "10", "queueMaxRetainedReservations": "16",
		"queueMaxReservedBytes": "600", "firstContactBytes": "200", "totalStoreBytes": "1800",
		"authorityEvidenceBytes": "0",
	}
}

func TestWindowsRelayV2BudgetWorkerReceiptBindsExactPolicy(t *testing.T) {
	policy := testWindowsRelayV2BudgetPolicy()
	binding := windowsRelayWorkerBinding{Project: "pawtalk-" + strings.Repeat("1", 12),
		RelayID: strings.Repeat("a", 64), Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("2", 32)}
	head := windowsRelayAuthorityHead{Revision: 6, Operation: strings.Repeat("c", 64), Digest: strings.Repeat("d", 64)}
	successor := windowsRelayAuthorityHead{Revision: 7, Operation: strings.Repeat("e", 64), Digest: strings.Repeat("f", 64)}
	var key [32]byte
	for index := range key {
		key[index] = 'K'
	}
	request, err := makeWindowsRelayV2BudgetWorkerRequest(binding, head, successor.Operation,
		strings.Repeat("3", 64), policy, nil, key)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := windowsRelayV2BudgetSplitDigest(binding.RelayID, binding.Generation, policy)
	if err != nil {
		t.Fatal(err)
	}
	reply := windowsRelayV2BudgetFrame{Version: 1, Binding: binding, Head: head,
		Operation: successor.Operation, Nonce: strings.Repeat("3", 64), PolicyDigest: digest, Successor: &successor}
	proof, err := windowsRelayHostFrameMAC(key, windowsRelayV2BudgetDomain(false, true),
		windowsRelayV2BudgetFrameFields(reply, true))
	if err != nil {
		t.Fatal(err)
	}
	reply.MAC = hex.EncodeToString(proof)
	raw, err := json.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	if got, err := verifyWindowsRelayV2BudgetWorkerResponse(request, raw, key, false); err != nil || got != successor {
		t.Fatalf("rejected exact F7 plan receipt: %v", err)
	}
	reply.PolicyDigest = strings.Repeat("0", 64)
	changed, err := json.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyWindowsRelayV2BudgetWorkerResponse(request, append(changed, '\n'), key, false); err == nil {
		t.Fatal("accepted changed F7 split digest")
	}
}

func TestWindowsRelayV2BudgetApprovalCannotRollbackOrChangeSplit(t *testing.T) {
	policy := testWindowsRelayV2BudgetPolicy()
	relayID, generation := strings.Repeat("a", 64), strings.Repeat("b", 64)
	head := windowsRelayAuthorityHead{Revision: 6, Operation: strings.Repeat("c", 64), Digest: strings.Repeat("d", 64)}
	var key [32]byte
	for index := range key {
		key[index] = 'K'
	}
	record, err := makeWindowsRelayV2BudgetApproval(relayID, generation, head, strings.Repeat("e", 64), policy, key)
	if err != nil {
		t.Fatal(err)
	}
	if record["approvalDigest"] != "3d63e9b81668f59f88fd1085a11a127d7c146baac89f46942982af966a5f3d2f" ||
		record["approvalMAC"] != "89069d99fe07c671bd4864c329dbaf38ed8543deca94b43e06f8360fc3b46afc" {
		t.Fatal("Windows F7 Host approval does not match Linux frame")
	}
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyWindowsRelayV2BudgetApproval(raw, relayID, generation, head, key); err != nil {
		t.Fatal(err)
	}
	changedHead := head
	changedHead.Revision++
	if _, err := verifyWindowsRelayV2BudgetApproval(raw, relayID, generation, changedHead, key); err == nil {
		t.Fatal("accepted approval under a later F head")
	}
	var otherKey [32]byte
	for index := range otherKey {
		otherKey[index] = 'X'
	}
	if _, err := verifyWindowsRelayV2BudgetApproval(raw, relayID, generation, head, otherKey); err == nil {
		t.Fatal("accepted approval from a different Host key")
	}
	policy["queueMaxReservedBytes"] = "601"
	forged, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyWindowsRelayV2BudgetApproval(forged, relayID, generation, head, key); err == nil {
		t.Fatal("accepted a changed split with an old Host MAC")
	}
	policy["queueMaxReservedBytes"] = "600"
	policy["authorityEvidenceBytes"] = "1024"
	forged, err = json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyWindowsRelayV2BudgetApproval(forged, relayID, generation, head, key); err == nil {
		t.Fatal("accepted changed evidence budget with an old Host MAC")
	}
	delete(policy, "authorityEvidenceBytes")
	forged, err = json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyWindowsRelayV2BudgetApproval(forged, relayID, generation, head, key); err == nil {
		t.Fatal("accepted legacy F7 approval without evidence budget")
	}
}

func TestWindowsRelayV2BudgetDigestMatchesLinuxVector(t *testing.T) {
	policy := testWindowsRelayV2BudgetPolicy()
	relayID, generation := strings.Repeat("a", 64), strings.Repeat("b", 64)
	got, err := windowsRelayV2BudgetSplitDigest(relayID, generation, policy)
	if err != nil || got != "4482e7b304968e61d41abe896b7d1669392d0b903a5938df907abfa486d38f38" {
		t.Fatalf("F7 exact digest mismatch: %s, %v", got, err)
	}
	for _, mutation := range []struct {
		field string
		value any
	}{
		{"mailboxBytes", "1601"}, {"queueMaxReservations", "010"},
		{"queueMaxRetainedReservations", "15"}, {"totalStoreBytes", "1900"},
		{"authorityEvidenceBytes", "00"}, {"authorityEvidenceBytes", "9007199254740992"},
	} {
		copy := testWindowsRelayV2BudgetPolicy()
		copy[mutation.field] = mutation.value
		if _, err := windowsRelayV2BudgetSplitDigest(relayID, generation, copy); err == nil {
			t.Fatalf("accepted invalid F7 field %s", mutation.field)
		}
	}
	enabled := testWindowsRelayV2BudgetPolicy()
	enabled["authorityEvidenceBytes"] = "1024"
	if different, err := windowsRelayV2BudgetSplitDigest(relayID, generation, enabled); err != nil || different == got {
		t.Fatal("F7 evidence budget is not bound to split digest", err)
	}
	policy["v2"].(map[string]any)["streamID"] = policy["previousV1"].(map[string]any)["streamID"]
	if _, err := windowsRelayV2BudgetSplitDigest(relayID, generation, policy); err == nil {
		t.Fatal("accepted v1 physical stream as v2")
	}
	shrunk := testWindowsRelayV2BudgetPolicy()
	shrunk["nextV1"].(map[string]any)["maxBytes"] = "800"
	if _, err := windowsRelayV2BudgetSplitDigest(relayID, generation, shrunk); err == nil {
		t.Fatal("accepted F7 physical v1 shrink without a stopped broker transition")
	}
}

func TestWindowsRelayV2BudgetBrokerMACMatchesPython(t *testing.T) {
	policy := testWindowsRelayV2BudgetPolicy()
	binding := windowsRelayWorkerBinding{Project: "pawtalk-" + strings.Repeat("1", 12),
		RelayID: strings.Repeat("a", 64), Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("2", 32)}
	head := windowsRelayAuthorityHead{Revision: 6, Operation: strings.Repeat("c", 64), Digest: strings.Repeat("d", 64)}
	successor := windowsRelayAuthorityHead{Revision: 7, Operation: strings.Repeat("e", 64), Digest: strings.Repeat("f", 64)}
	var key [32]byte
	for i := range key {
		key[i] = 'K'
	}
	request, err := makeWindowsRelayV2BudgetBrokerRequest(binding, head, successor,
		successor.Operation, strings.Repeat("6", 64), policy, "390", key)
	if err != nil {
		t.Fatal(err)
	}
	var sent windowsRelayV2BudgetBrokerFrame
	if json.Unmarshal(request, &sent) != nil || sent.MAC !=
		"de1aa2b5267f8e987a7bde67097fd8375ee553ac9bc7a71418dfcb62ed9699a8" {
		t.Fatal("Windows F7 broker request MAC differs from Python")
	}
	reply := sent
	reply.Key, reply.Policy = "", nil
	proof, err := windowsRelayHostFrameMAC(key, "pawtalk-relay-v2-budget-broker-response-v1",
		windowsRelayV2BudgetBrokerFields(reply))
	if err != nil {
		t.Fatal(err)
	}
	reply.MAC = hex.EncodeToString(proof)
	raw, err := json.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := verifyWindowsRelayV2BudgetBrokerResponse(request, append(raw, '\n'), key); err != nil || got != successor {
		t.Fatalf("F7 broker receipt rejected: %v", err)
	}
	reply.MaxEnvelopeBytes = "391"
	changed, err := json.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyWindowsRelayV2BudgetBrokerResponse(request, append(changed, '\n'), key); err == nil {
		t.Fatal("F7 broker accepted changed physical envelope")
	}
}
