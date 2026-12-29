package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestPreacceptResetPlanBindsHostRowsAndVersionFour(t *testing.T) {
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	operation := strings.Repeat("c", 64)
	encoded, digest := testRelayDenyPolicyRows(t, 2)
	rows := []relayDenyPolicyRow{
		{ProfileID: strings.Repeat("0", 63) + "1", Revision: 1, ChangedAtMS: 1001},
		{ProfileID: strings.Repeat("0", 63) + "2", Banned: true, Revision: 2, ChangedAtMS: 1002},
	}
	wire := []byte("[[\"" + rows[0].ProfileID + "\",false,1,1001],[\"" + rows[1].ProfileID + "\",true,2,1002]]")
	head, err := planRelayPreacceptResetFromHostRows(t.Context(), scope, operation, digest, bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	want, err := planRelayDenyPolicyGenesisForProtocol(t.Context(), scope, operation, digest, rows, 4)
	if err != nil || head != want {
		t.Fatalf("v4 plan differed: got %+v, want %+v: %v", head, want, err)
	}
	if legacy, err := planRelayDenyPolicyGenesis(t.Context(), scope, operation, digest, rows); err != nil || legacy.Digest == head.Digest {
		t.Fatalf("v3 plan matched v4: %+v, %v", legacy, err)
	}
	if len(encoded) != 2 {
		t.Fatal("invalid fixture")
	}
	for _, changed := range [][]byte{
		append(bytes.Clone(wire), '\n'),
		bytes.Replace(wire, []byte("true"), []byte("false"), 1),
		[]byte("null"),
		[]byte("[]"),
	} {
		if _, err := planRelayPreacceptResetFromHostRows(t.Context(), scope, operation, digest, bytes.NewReader(changed)); !errors.Is(err, errRelayDenyPolicyWire) {
			t.Fatalf("changed Host projection accepted: %s, %v", changed, err)
		}
	}
}
