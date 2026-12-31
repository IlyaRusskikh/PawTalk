package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestSuccessorPreKeyResetPlanUsesF6ProjectionAndCanonicalHostPolicy(t *testing.T) {
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	operation := strings.Repeat("c", 64)
	_, digest := testRelayDenyPolicyRows(t, 0)
	f6, err := planRelaySuccessorPreKeyResetFromHostRows(t.Context(), scope, operation, digest, bytes.NewReader([]byte("[]")))
	if err != nil {
		t.Fatal(err)
	}
	want, err := planRelayDenyPolicyGenesisForProtocol(t.Context(), scope, operation, digest, []relayDenyPolicyRow{}, 6)
	if err != nil || f6 != want {
		t.Fatalf("wrong F6 reset head: %+v, %+v, %v", f6, want, err)
	}
	f5, err := planRelayDecisionResetFromHostRows(t.Context(), scope, operation, digest, bytes.NewReader([]byte("[]")))
	if err != nil || f5.Digest == f6.Digest {
		t.Fatal("F6 reset reused F5 digest")
	}
	for _, wire := range [][]byte{nil, []byte("[]\n"), []byte("null")} {
		if _, err := planRelaySuccessorPreKeyResetFromHostRows(t.Context(), scope, operation, digest, bytes.NewReader(wire)); !errors.Is(err, errRelayDenyPolicyWire) {
			t.Fatalf("F6 accepted invalid policy %q: %v", wire, err)
		}
	}
}
