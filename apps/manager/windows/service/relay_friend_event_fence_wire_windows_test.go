//go:build windows

package main

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func testWindowsFriendEventFenceRequest(t *testing.T) ([]byte, [32]byte, windowsFriendEventFenceFrame) {
	t.Helper()
	var secret [32]byte
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	binding := windowsRelayWorkerBinding{Project: "pawtalk-012345abcdef", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	head := windowsRelayAuthorityHead{Revision: 10, Operation: strings.Repeat("f", 64), Digest: strings.Repeat("1", 64)}
	frame := windowsFriendEventFenceFrame{Version: 1, Binding: binding,
		Scope: windowsCommunityDisclosureScope{Project: binding.Project, ServerID: strings.Repeat("d", 32),
			CutoverDigest: strings.Repeat("e", 64), RelayID: binding.RelayID, GenerationID: binding.Generation},
		Head: head, Lineage: windowsFriendDecisionLineage{
			PredecessorHead: windowsRelayAuthorityHead{Revision: 8, Operation: strings.Repeat("2", 64), Digest: strings.Repeat("3", 64)},
			TransitionHead:  windowsRelayAuthorityHead{Revision: 9, Operation: strings.Repeat("4", 64), Digest: strings.Repeat("5", 64)},
			ApprovalDigest:  strings.Repeat("6", 64)},
		RequesterID: strings.Repeat("7", 64), RequestID: strings.Repeat("8", 64), EventDigest: strings.Repeat("9", 64),
		Nonce: strings.Repeat("0", 64), IssuedAtMS: 1800000000000, ExpiresAtMS: 1800000005000}
	raw, err := makeWindowsFriendEventFenceRequest(frame, secret)
	if err != nil {
		t.Fatal(err)
	}
	return raw, secret, frame
}

func TestWindowsFriendEventFenceWireCompleteAndOneUse(t *testing.T) {
	request, secret, reply := testWindowsFriendEventFenceRequest(t)
	var sent windowsFriendEventFenceFrame
	if err := json.Unmarshal(request, &sent); err != nil || sent.MAC != "1833b5cc24b0673641895871c3085719dbeab6f959d98be283cc2e77b599b51e" {
		t.Fatalf("cross-platform request MAC mismatch: %v", err)
	}
	count := 2
	reply.DecisionHeadDigest = strings.Repeat("a", 64)
	reply.CurrentDecisionHeadDigest = strings.Repeat("b", 64)
	reply.AudienceDigest = strings.Repeat("c", 64)
	reply.Phase = "COMPLETE"
	reply.ReceiptCount = &count
	reply.ReceiptsRoot = strings.Repeat("d", 64)
	reply.EvidenceDigest = strings.Repeat("e", 64)
	fields, err := reply.fields(true)
	if err != nil {
		t.Fatal(err)
	}
	mac, err := windowsRelayHostFrameMAC(secret, windowsFriendEventFenceDomain+"response-v1", fields)
	if err != nil {
		t.Fatal(err)
	}
	reply.MAC = hex.EncodeToString(mac)
	if reply.MAC != "7aee5084adcdf440eb912cae1e581c8e1e762f6bd716029e89ccb060c35535fa" {
		t.Fatal("cross-platform response MAC mismatch")
	}
	raw, _ := json.Marshal(reply)
	raw = append(raw, '\n')
	used := false
	consume := func(string) bool {
		if used {
			return false
		}
		used = true
		return true
	}
	if _, err := verifyWindowsFriendEventFenceResponse(request, raw, secret, 1800000000001, consume); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyWindowsFriendEventFenceResponse(request, raw, secret, 1800000000002, consume); err == nil {
		t.Fatal("accepted replayed Host nonce")
	}
	if _, err := verifyWindowsFriendEventFenceResponse(request, raw, secret, 1800000005000, func(string) bool { return true }); err == nil {
		t.Fatal("accepted expired Host reply")
	}
	reply.Phase = "PENDING"
	bad, _ := json.Marshal(reply)
	if _, err := verifyWindowsFriendEventFenceResponse(request, append(bad, '\n'), secret, 1800000000001,
		func(string) bool { return true }); err == nil {
		t.Fatal("accepted incomplete fence")
	}
}

func TestWindowsFriendEventFenceLiveChallengeVectorsAndReplay(t *testing.T) {
	_, secret, opening := testWindowsFriendEventFenceRequest(t)
	fields, err := opening.fields(false)
	if err != nil {
		t.Fatal(err)
	}
	mac, err := windowsRelayHostFrameMAC(secret, windowsFriendEventFenceLiveDomain+"begin-request-v1", fields)
	if err != nil {
		t.Fatal(err)
	}
	opening.MAC = hex.EncodeToString(mac)
	if opening.MAC != "033025ab19f44946cd10400031eea0c389f8cdb03ed83159f9ee0d4dcfc3f3b1" {
		t.Fatal("begin vector mismatch")
	}
	encode := func(operation string, frame windowsFriendEventFenceFrame) []byte {
		raw, err := json.Marshal(windowsFriendEventFenceLiveEnvelope{Operation: operation, Request: frame})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	beginRaw := encode("friend-event-fence-host-read-begin-v7", opening)
	answerRaw, pending, err := windowsFriendEventFenceLiveBegin(beginRaw, opening.Binding, secret,
		opening.IssuedAtMS, strings.Repeat("2", 64))
	if err != nil {
		t.Fatal(err)
	}
	var answer windowsFriendEventFenceLiveBeginReceipt
	if json.Unmarshal(answerRaw, &answer) != nil || answer.ExpiresAtMS != 1800000004000 ||
		answer.MAC != "f3b2d0b7cf32244b3801d7d9c882c1b47b98ebd29e08ee57146333e4acf4d663" {
		t.Fatal("Host challenge vector mismatch")
	}
	count := 2
	closing := opening
	closing.Challenge = answer.Challenge
	closing.ExpiresAtMS = answer.ExpiresAtMS
	closing.DecisionHeadDigest = strings.Repeat("a", 64)
	closing.CurrentDecisionHeadDigest = strings.Repeat("b", 64)
	closing.AudienceDigest = strings.Repeat("c", 64)
	closing.Phase = "COMPLETE"
	closing.ReceiptCount = &count
	closing.ReceiptsRoot = strings.Repeat("d", 64)
	closing.EvidenceDigest = strings.Repeat("e", 64)
	fields, err = closing.fields(true)
	if err != nil {
		t.Fatal(err)
	}
	insert := len(fields) - 7
	fields = append(fields[:insert:insert], append([]string{closing.Challenge}, fields[insert:]...)...)
	mac, err = windowsRelayHostFrameMAC(secret, windowsFriendEventFenceLiveDomain+"finish-request-v1", fields)
	if err != nil {
		t.Fatal(err)
	}
	closing.MAC = hex.EncodeToString(mac)
	if closing.MAC != "fc9403c57a04bdf998f7bc4fe58a16aec0aaf840b4ed8281fb4d65842be0666a" {
		t.Fatal("finish vector mismatch")
	}
	finishRaw := encode("friend-event-fence-host-read-finish-v7", closing)
	receiptRaw, _, err := windowsFriendEventFenceLiveFinish(finishRaw, pending, secret, closing.IssuedAtMS+1)
	if err != nil {
		t.Fatal(err)
	}
	var receipt windowsFriendEventFenceLiveFinishReceipt
	if json.Unmarshal(receiptRaw, &receipt) != nil ||
		receipt.MAC != "7cafcde0c912da446f40714c4e0e3150d14c8e9d9f257118e2283ff3a41a4eed" {
		t.Fatal("finish receipt vector mismatch")
	}
	if _, _, err := windowsFriendEventFenceLiveFinish(finishRaw, pending, secret, closing.IssuedAtMS+2); err == nil {
		t.Fatal("accepted one-use challenge replay")
	}
	answerRaw, pending, err = windowsFriendEventFenceLiveBegin(beginRaw, opening.Binding, secret,
		opening.IssuedAtMS, strings.Repeat("2", 64))
	if err != nil || len(answerRaw) == 0 {
		t.Fatal("could not issue independent challenge")
	}
	closing.Phase = "PENDING"
	bad := encode("friend-event-fence-host-read-finish-v7", closing)
	if _, _, err := windowsFriendEventFenceLiveFinish(bad, pending, secret, closing.IssuedAtMS+1); err == nil {
		t.Fatal("accepted incomplete fence")
	}
}

func TestWindowsFriendEventFenceHostRejectsStaleLineageAndBrokerReady(t *testing.T) {
	_, _, frame := testWindowsFriendEventFenceRequest(t)
	marker := &windowsRelayV2BudgetMigrationMarker{Predecessor: frame.Lineage.PredecessorHead,
		Successor: frame.Lineage.TransitionHead, ApprovalDigest: frame.Lineage.ApprovalDigest}
	if !windowsFriendEventFenceLineageMatches(marker, frame.Lineage) {
		t.Fatal("exact F7 lineage rejected")
	}
	changed := frame.Lineage
	changed.ApprovalDigest = strings.Repeat("0", 64)
	if windowsFriendEventFenceLineageMatches(marker, changed) ||
		windowsFriendEventFenceLineageMatches(nil, frame.Lineage) {
		t.Fatal("accepted missing or changed migration approval")
	}
	physical := strings.Repeat("a", 64)
	now := time.Now().UnixMilli()
	active := &windowsRelayPinnedCommunitySession{brokerReady: &windowsRelayV2BrokerStatusReady{
		binding: frame.Binding, head: frame.Head, physicalDigest: physical,
		expires: now + 5000}}
	if !active.windowsFriendEventFenceBrokerReady(frame.Binding, frame.Head, physical,
		now) {
		t.Fatal("rejected fresh exact broker status")
	}
	foreign := frame.Binding
	foreign.RuntimeID = strings.Repeat("d", 32)
	if active.windowsFriendEventFenceBrokerReady(foreign, frame.Head, physical, now) ||
		active.windowsFriendEventFenceBrokerReady(frame.Binding, frame.Head, strings.Repeat("b", 64), now) ||
		active.windowsFriendEventFenceBrokerReady(frame.Binding, frame.Head, physical, now+5000) {
		t.Fatal("accepted stale process, physical state or status deadline")
	}
	if !active.consumeWindowsRelayV2BrokerStatus(frame.Binding, frame.Head, physical) {
		t.Fatal("could not consume exact broker status")
	}
	if active.windowsFriendEventFenceBrokerReady(frame.Binding, frame.Head, physical, now) {
		t.Fatal("accepted consumed broker status")
	}
}
