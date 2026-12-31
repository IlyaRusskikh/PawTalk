package main

import (
	"context"
	"testing"
)

// F7 capacity migration does not itself qualify the friend-decision Host
// issuer or the Client's mixed-epoch signature chain. Keep every independent
// entry point closed until one reviewed v7 contract replaces this test.
func TestFriendDecisionF7RequiresQualifiedHostAndClientContract(t *testing.T) {
	if relayPreacceptAuthorityProtocol(7) {
		t.Fatal("F7 opened preaccept delivery before exact Host and Client qualification")
	}
	if schema, request, response, attestation, operation, err := friendDecisionHostVersion(7); err != nil || schema != 3 || request == friendDecisionHostRequestDomain ||
		response == friendDecisionHostResponseDomain || attestation == friendDecisionHostAttestationDomain ||
		operation != "friend-decision-observe-v7" {
		t.Fatal("F7 Host frame was not separated from F5/F6")
	}
	if _, err := relayFriendDecisionSignatureFrame(7, "transfer", "historical-f6"); err == nil {
		t.Fatal("F7 reused an earlier Client decision signature frame")
	}
	if _, err := verifyFriendDecisionSnapshotProtocol(context.Background(), "unused",
		[]byte(`{}`), 7); err == nil {
		t.Fatal("F7 accepted a decision snapshot without an exact worker contract")
	}
	if schema, _, _, _, _, err := friendDecisionHostVersion(6); err != nil || schema != 2 {
		t.Fatalf("existing F6 Host observation changed: schema=%d err=%v", schema, err)
	}
}
