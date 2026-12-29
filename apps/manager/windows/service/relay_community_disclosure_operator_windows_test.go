//go:build windows

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWindowsCommunityDisclosureArmRequiresExactElevatedCommand(t *testing.T) {
	command := windowsCommunityDisclosureArmCommand{Action: "arm",
		Scope: windowsCommunityDisclosureScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
			CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64),
			GenerationID: strings.Repeat("4", 64)}}
	wire, err := json.Marshal(command)
	if err != nil {
		t.Fatal(err)
	}
	if parsed, ok := parseWindowsCommunityDisclosureArmCommand(string(wire)); !ok || parsed != command {
		t.Fatal("valid exact arm command rejected")
	}
	for _, candidate := range []string{
		strings.Replace(string(wire), `"action":"arm"`, `"action":"reset"`, 1),
		strings.Replace(string(wire), `"action":`, `"action":"arm","action":`, 1),
		strings.Replace(string(wire), `"scope":`, `"other":true,"scope":`, 1),
		strings.Replace(string(wire), command.Scope.GenerationID, strings.Repeat("0", 63), 1),
		" " + string(wire),
	} {
		if _, ok := parseWindowsCommunityDisclosureArmCommand(candidate); ok {
			t.Fatalf("unsafe arm command accepted: %s", candidate)
		}
	}
	if _, err := (*windowsRelayResidentOwner)(nil).armCommunityDisclosure(t.Context(), string(wire), func() bool { return true }); err == nil {
		t.Fatal("arm accepted without resident Host")
	}
}

func TestWindowsCommunityDisclosureVirginReceiptRequiresExactScope(t *testing.T) {
	scope := windowsCommunityDisclosureScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64),
		GenerationID: strings.Repeat("4", 64)}
	nonce := strings.Repeat("a", 64)
	raw, _ := json.Marshal(struct {
		Schema int                             `json:"schema"`
		Nonce  string                          `json:"nonce"`
		Scope  windowsCommunityDisclosureScope `json:"scope"`
	}{1, nonce, scope})
	if !windowsCommunityDisclosureVirginReceiptMatches(raw, nonce, scope) ||
		windowsCommunityDisclosureVirginReceiptMatches(raw, strings.Repeat("b", 64), scope) {
		t.Fatal("virgin worker nonce contract broken")
	}
	foreign := scope
	foreign.GenerationID = strings.Repeat("c", 64)
	if windowsCommunityDisclosureVirginReceiptMatches(raw, nonce, foreign) ||
		windowsCommunityDisclosureVirginReceiptMatches(append([]byte(`{"unknown":true,`), raw[1:]...), nonce, scope) {
		t.Fatal("foreign or noncanonical virgin scope accepted")
	}
}
