//go:build windows

package main

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestWindowsFriendEventFenceCompletedResultRequiresExactChallengeAndCompleteEvidence(t *testing.T) {
	_, secret, proof := testWindowsFriendEventFenceRequest(t)
	count := 2
	proof.Challenge = strings.Repeat("1", 64)
	proof.DecisionHeadDigest = strings.Repeat("a", 64)
	proof.CurrentDecisionHeadDigest = strings.Repeat("b", 64)
	proof.AudienceDigest = strings.Repeat("c", 64)
	proof.Phase = "COMPLETE"
	proof.ReceiptCount = &count
	proof.ReceiptsRoot = strings.Repeat("d", 64)
	proof.EvidenceDigest = strings.Repeat("e", 64)
	fields, err := proof.fields(true)
	if err != nil {
		t.Fatal(err)
	}
	insert := len(fields) - 7
	fields = append(fields[:insert:insert], append([]string{proof.Challenge}, fields[insert:]...)...)
	mac, err := windowsRelayHostFrameMAC(secret,
		windowsFriendEventFenceLiveDomain+"finish-response-v1", fields)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := json.Marshal(windowsFriendEventFenceLiveFinishReceipt{Version: 1,
		Nonce: proof.Nonce, Challenge: proof.Challenge,
		EvidenceDigest: proof.EvidenceDigest, MAC: hex.EncodeToString(mac)})
	if err != nil {
		t.Fatal(err)
	}
	seed := []byte(strings.Repeat("q", 32))
	now := time.UnixMilli(proof.IssuedAtMS + 100)
	result, err := appendWindowsFriendEventFenceOutcome(initial, proof, secret, seed, now)
	if err != nil {
		t.Fatal(err)
	}
	var receipt windowsFriendEventFenceLiveFinishReceipt
	if json.Unmarshal(result, &receipt) != nil || receipt.Outcome == nil ||
		receipt.Outcome.AudienceCount != 2 || receipt.Outcome.ReceiptCount != 2 ||
		receipt.Outcome.ReceiptsRoot != proof.ReceiptsRoot ||
		receipt.Outcome.ClientNonce != proof.Nonce {
		t.Fatal("signed all-holder result missing exact protected read")
	}
	changed := proof
	changed.Phase = "PENDING"
	if _, err := appendWindowsFriendEventFenceOutcome(initial, changed, secret, seed, now); err == nil {
		t.Fatal("pending result signed as complete")
	}
	changed = proof
	changed.EvidenceDigest = strings.Repeat("0", 64)
	if _, err := appendWindowsFriendEventFenceOutcome(initial, changed, secret, seed, now); err == nil {
		t.Fatal("other receipt evidence accepted")
	}
	changed = proof
	changed.Challenge = strings.Repeat("0", 64)
	if _, err := appendWindowsFriendEventFenceOutcome(initial, changed, secret, seed, now); err == nil {
		t.Fatal("foreign one-use challenge accepted")
	}
	if _, err := appendWindowsFriendEventFenceOutcome(result, proof, secret, seed, now); err == nil {
		t.Fatal("already signed finish response signed again")
	}
	wrong := secret
	wrong[0] ^= 1
	if _, err := appendWindowsFriendEventFenceOutcome(initial, proof, wrong, seed, now); err == nil {
		t.Fatal("foreign runtime MAC accepted")
	}
}
