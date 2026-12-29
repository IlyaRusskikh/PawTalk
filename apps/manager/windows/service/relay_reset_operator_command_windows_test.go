//go:build windows

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestProtectedResetOperatorCommandExactScope(t *testing.T) {
	proposal := strings.Repeat("a", 64)
	operation := strings.Repeat("b", 64)
	for _, test := range []struct {
		name string
		raw  string
		ok   bool
	}{
		{"confirm", `{"action":"confirm","proposal":"` + proposal + `","operation":""}`, true},
		{"continue", `{"action":"continue","proposal":"` + proposal + `","operation":"` + operation + `"}`, true},
		{"implicit operation", `{"action":"confirm","proposal":"` + proposal + `"}`, false},
		{"confirm with operation", `{"action":"confirm","proposal":"` + proposal + `","operation":"` + operation + `"}`, false},
		{"continue without operation", `{"action":"continue","proposal":"` + proposal + `","operation":""}`, false},
		{"duplicate proposal", `{"action":"confirm","proposal":"` + proposal + `","proposal":"` + proposal + `","operation":""}`, false},
		{"extra authority", `{"action":"confirm","proposal":"` + proposal + `","operation":"","force":true}`, false},
		{"noncanonical", `{ "action":"confirm","proposal":"` + proposal + `","operation":""}`, false},
		{"wrong proposal", `{"action":"confirm","proposal":"` + strings.Repeat("0", 63) + `","operation":""}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, ok := parseWindowsRelayProtectedResetCommand(test.raw)
			if ok != test.ok {
				t.Fatalf("command acceptance: got %v, want %v", ok, test.ok)
			}
		})
	}
	valid := windowsRelayProtectedResetCommand{Action: "continue", Proposal: proposal, Operation: operation}
	encoded, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parseWindowsRelayProtectedResetCommand(string(encoded)); !ok {
		t.Fatal("canonical client command rejected")
	}
}
