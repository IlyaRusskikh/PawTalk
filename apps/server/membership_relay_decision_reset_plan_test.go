package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestDecisionResetPlanBindsCanonicalHostRowsAndVersionFive(t *testing.T) {
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	operation := strings.Repeat("c", 64)
	_, digest := testRelayDenyPolicyRows(t, 2)
	first, second := strings.Repeat("0", 63)+"1", strings.Repeat("0", 63)+"2"
	wire := []byte(`[["` + first + `",false,1,1001],["` + second + `",true,2,1002]]`)
	rows := []relayDenyPolicyRow{{ProfileID: first, Revision: 1, ChangedAtMS: 1001},
		{ProfileID: second, Banned: true, Revision: 2, ChangedAtMS: 1002}}
	head, err := planRelayDecisionResetFromHostRows(t.Context(), scope, operation, digest, bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	want, err := planRelayDenyPolicyGenesisForProtocol(t.Context(), scope, operation, digest, rows, 5)
	if err != nil || head != want {
		t.Fatalf("v5 plan differed: got %+v, want %+v: %v", head, want, err)
	}
	v4, err := planRelayPreacceptResetFromHostRows(t.Context(), scope, operation, digest, bytes.NewReader(wire))
	if err != nil || v4.Digest == head.Digest {
		t.Fatalf("v4 reused v5 digest: %+v, %v", v4, err)
	}
	for _, changed := range [][]byte{
		append(bytes.Clone(wire), '\n'),
		bytes.Replace(wire, []byte("true"), []byte("false"), 1),
		bytes.Replace(wire, []byte("1002"), []byte("1002.0"), 1),
		[]byte("null"),
		[]byte("[]"),
		[]byte(`[["` + second + `",true,2,1002],["` + first + `",false,1,1001]]`),
	} {
		if _, err := planRelayDecisionResetFromHostRows(t.Context(), scope, operation, digest, bytes.NewReader(changed)); !errors.Is(err, errRelayDenyPolicyWire) {
			t.Fatalf("changed Host projection accepted: %s, %v", changed, err)
		}
	}
	if _, err := planRelayDecisionResetFromHostRows(t.Context(), scope, operation, digest, nil); !errors.Is(err, errRelayDenyPolicyWire) {
		t.Fatalf("missing Host projection accepted: %v", err)
	}
}

func TestDecisionResetPlanCommandRequiresExactArgumentsAndDoesNotOpenRoom(t *testing.T) {
	room := filepath.Join(t.TempDir(), "unopened-room")
	t.Setenv("PAWTALK_DATA_DIR", room)
	for _, args := range [][]string{{"relay-decision-reset-plan"},
		{"relay-decision-reset-plan", "extra"}} {
		if err := standalone(args); !errors.Is(err, errRelayServerAuthorityMismatch) {
			t.Fatalf("invalid command accepted: %v", err)
		}
	}
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	operation := strings.Repeat("c", 64)
	_, digest := testRelayDenyPolicyRows(t, 0)
	inputPath := filepath.Join(t.TempDir(), "host-policy.json")
	if err := os.WriteFile(inputPath, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(inputPath)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.CreateTemp(t.TempDir(), "v5-head-*.json")
	if err != nil {
		t.Fatal(err)
	}
	outputPath := out.Name()
	originalIn, originalOut := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = in, out
	defer func() { os.Stdin, os.Stdout = originalIn, originalOut }()
	err = standalone([]string{"relay-decision-reset-plan", scope.RelayID, scope.GenerationID, operation, digest})
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	var head relayHostAuthorityHead
	if err := json.Unmarshal(raw, &head); err != nil {
		t.Fatal(err)
	}
	want, err := planRelayDenyPolicyGenesisForProtocol(t.Context(), scope, operation, digest, []relayDenyPolicyRow{}, 5)
	if err != nil || head != want {
		t.Fatalf("command returned wrong v5 head: %+v, want %+v: %v", head, want, err)
	}
	if _, err := os.Stat(room); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("planning opened the managed room: %v", err)
	}
}
