//go:build windows

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWindowsCommunityDisclosureWorkerReceiptRequiresExactHeadAndNonce(t *testing.T) {
	head := windowsCommunityDisclosureHead{Sequence: 4,
		OperationID: strings.Repeat("a", 64), AuthorityDigest: strings.Repeat("b", 64)}
	nonce := strings.Repeat("c", 64)
	valid, err := json.Marshal(windowsCommunityDisclosureVerifyReceipt{Schema: 1, Nonce: nonce, Head: head})
	if err != nil || !windowsCommunityDisclosureReceiptMatches(valid, nonce, head) {
		t.Fatal("exact worker receipt rejected")
	}
	legacy, err := json.Marshal(windowsCommunityDisclosureVerifyReceipt{Schema: 2, Nonce: nonce, Head: head})
	if err != nil || !windowsCommunityDisclosureReceiptMatches(legacy, nonce, head, true) ||
		windowsCommunityDisclosureReceiptMatches(legacy, nonce, head) ||
		windowsCommunityDisclosureReceiptMatches(valid, nonce, head, true) {
		t.Fatal("legacy receipt schema crossed normal verifier boundary")
	}
	for name, raw := range map[string][]byte{
		"other nonce":   []byte(strings.Replace(string(valid), nonce, strings.Repeat("d", 64), 1)),
		"other head":    []byte(strings.Replace(string(valid), head.AuthorityDigest, strings.Repeat("e", 64), 1)),
		"duplicate key": []byte(strings.Replace(string(valid), `"nonce":`, `"nonce":"`+nonce+`","nonce":`, 1)),
		"unknown field": []byte(strings.Replace(string(valid), `"head":`, `"extra":true,"head":`, 1)),
		"wrong case":    []byte(strings.Replace(string(valid), `"schema":`, `"Schema":`, 1)),
	} {
		if windowsCommunityDisclosureReceiptMatches(raw, nonce, head) {
			t.Fatalf("%s accepted", name)
		}
	}
}
