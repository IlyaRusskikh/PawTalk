package main

import (
	"strings"
	"testing"
)

func TestFriendEventFenceLiveManagerMACVectors(t *testing.T) {
	frame := friendEventFenceLiveFrame{Version: 1,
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
	beginMAC, err := frame.mac(key, false)
	if err != nil || beginMAC != "033025ab19f44946cd10400031eea0c389f8cdb03ed83159f9ee0d4dcfc3f3b1" {
		t.Fatal("Manager live begin MAC mismatch", err, beginMAC)
	}
	challenge := friendEventFenceLiveBeginResponse{Version: 1, Nonce: frame.Nonce,
		Challenge: strings.Repeat("2", 64), ExpiresAtMS: 1800000004000}
	challengeMAC, err := challenge.mac(key, frame)
	if err != nil || challengeMAC != "f3b2d0b7cf32244b3801d7d9c882c1b47b98ebd29e08ee57146333e4acf4d663" {
		t.Fatal("Manager live challenge MAC mismatch", err, challengeMAC)
	}
	frame.ExpiresAtMS, frame.Challenge = challenge.ExpiresAtMS, challenge.Challenge
	count := 2
	frame.DecisionHeadDigest, frame.CurrentDecisionHeadDigest = strings.Repeat("a", 64), strings.Repeat("b", 64)
	frame.AudienceDigest, frame.Phase, frame.ReceiptCount = strings.Repeat("c", 64), "COMPLETE", &count
	frame.ReceiptsRoot, frame.EvidenceDigest = strings.Repeat("d", 64), strings.Repeat("e", 64)
	finishMAC, err := frame.mac(key, true)
	if err != nil || finishMAC != "fc9403c57a04bdf998f7bc4fe58a16aec0aaf840b4ed8281fb4d65842be0666a" {
		t.Fatal("Manager live finish MAC mismatch", err, finishMAC)
	}
	reply := friendEventFenceLiveFinishResponse{Version: 1, Nonce: frame.Nonce,
		Challenge: frame.Challenge, EvidenceDigest: frame.EvidenceDigest}
	replyMAC, err := reply.mac(key, frame)
	if err != nil || replyMAC != "7cafcde0c912da446f40714c4e0e3150d14c8e9d9f257118e2283ff3a41a4eed" {
		t.Fatal("Manager live finish receipt MAC mismatch", err, replyMAC)
	}
}
