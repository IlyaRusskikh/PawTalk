package main

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestFriendEventFenceHostReadManagerMACVector(t *testing.T) {
	frame := friendEventFenceHostFrame{Version: 1,
		Binding: relayHostBinding{Project: "pawtalk-012345abcdef", RelayID: strings.Repeat("a", 64),
			Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)},
		Scope: relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef",
			ServerID: strings.Repeat("d", 32), CutoverDigest: strings.Repeat("e", 64),
			RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)},
		Head: relayHostAuthorityHead{Revision: 10, Operation: strings.Repeat("f", 64),
			Digest: strings.Repeat("1", 64)},
		Lineage: &relayFriendDecisionHostLineage{
			PredecessorHead: relayHostAuthorityHead{Revision: 8, Operation: strings.Repeat("2", 64),
				Digest: strings.Repeat("3", 64)},
			TransitionHead: relayHostAuthorityHead{Revision: 9, Operation: strings.Repeat("4", 64),
				Digest: strings.Repeat("5", 64)}, ApprovalDigest: strings.Repeat("6", 64)},
		RequesterID: strings.Repeat("7", 64), RequestID: strings.Repeat("8", 64),
		EventDigest: strings.Repeat("9", 64), Nonce: strings.Repeat("0", 64),
		IssuedAtMS: 1800000000000, ExpiresAtMS: 1800000005000}
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	frame.Key = hex.EncodeToString(key[:])
	requestMAC, err := frame.mac(key, false)
	if err != nil || requestMAC != "1833b5cc24b0673641895871c3085719dbeab6f959d98be283cc2e77b599b51e" {
		t.Fatal("Manager request MAC vector mismatch", err, requestMAC)
	}
	frame.MAC = requestMAC
	raw, err := json.Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	if _, decoded, err := decodeFriendEventFenceHostRequest(raw, frame.IssuedAtMS); err != nil || decoded != key {
		t.Fatal("exact Manager request rejected", err)
	}
	if _, _, err := decodeFriendEventFenceHostRequest(raw, frame.ExpiresAtMS); err == nil {
		t.Fatal("expired Host nonce accepted")
	}
	frame.Key = ""
	count := 2
	frame.DecisionHeadDigest, frame.CurrentDecisionHeadDigest = strings.Repeat("a", 64), strings.Repeat("b", 64)
	frame.AudienceDigest, frame.Phase, frame.ReceiptCount = strings.Repeat("c", 64), "COMPLETE", &count
	frame.ReceiptsRoot, frame.EvidenceDigest = strings.Repeat("d", 64), strings.Repeat("e", 64)
	responseMAC, err := frame.mac(key, true)
	if err != nil || responseMAC != "7aee5084adcdf440eb912cae1e581c8e1e762f6bd716029e89ccb060c35535fa" {
		t.Fatal("Manager response MAC vector mismatch", err, responseMAC)
	}
}
