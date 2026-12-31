package main

import "testing"

func TestFriendDecisionSignatureFrameDoesNotImplicitlyAuthorizeProtocol7(t *testing.T) {
	if _, err := relayFriendDecisionSignatureFrame(7, "genesis", "scope"); err == nil {
		t.Fatal("future protocol must not inherit F6 decision signature authority")
	}
	if _, err := relayFriendDecisionSignatureFrame(6, "genesis", "scope"); err != nil {
		t.Fatal("F6 signed frame denied", err)
	}
	if _, err := relayFriendDecisionSignatureFrame(5, "genesis", "scope"); err != nil {
		t.Fatal("F5 legacy signed frame denied", err)
	}
}
