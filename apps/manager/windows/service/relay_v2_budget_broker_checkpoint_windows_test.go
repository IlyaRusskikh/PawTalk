//go:build windows

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWindowsRelayV2BrokerCheckpointBindsPhysicalConfigAndReceipt(t *testing.T) {
	var key [32]byte
	key[0] = 9
	physical, err := windowsRelayV2PhysicalConfigDigest(strings.Repeat("a", 64), "1024")
	if err != nil || physical != "97d22dd9d5bb43f20b07d9930fe289a15e624bc34e4c80d8b8d412390fdc4b2f" {
		t.Fatalf("Windows physical config digest differs from cross-platform vector: %q, %v", physical, err)
	}
	checkpoint := windowsRelayV2BrokerCheckpoint{Schema: 1,
		Project: "pawtalk-000000000001", RelayID: strings.Repeat("b", 64),
		Generation: strings.Repeat("c", 64), ImageSHA256: strings.Repeat("d", 64),
		Predecessor: windowsRelayAuthorityHead{Revision: 6, Operation: strings.Repeat("e", 64),
			Digest: strings.Repeat("f", 64)},
		Successor: windowsRelayAuthorityHead{Revision: 7, Operation: strings.Repeat("1", 64),
			Digest: strings.Repeat("2", 64)},
		SplitDigest: strings.Repeat("a", 64), ApprovalDigest: strings.Repeat("3", 64),
		MaxEnvelope: "1024", PhysicalDigest: physical, ReceiptSHA256: strings.Repeat("4", 64)}
	raw, err := encodeWindowsRelayV2BrokerCheckpoint(checkpoint, key)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeWindowsRelayV2BrokerCheckpoint(raw, key)
	if err != nil || decoded != checkpointWithMAC(checkpoint, key) {
		t.Fatalf("rejected signed physical checkpoint: %v", err)
	}
	for _, field := range []string{"approvalDigest", "splitDigest", "physicalDigest", "receiptSha256", "maxEnvelopeBytes"} {
		var value map[string]any
		if err := json.Unmarshal(raw, &value); err != nil {
			t.Fatal(err)
		}
		if field == "maxEnvelopeBytes" {
			value[field] = "1025"
		} else {
			value[field] = strings.Repeat("9", 64)
		}
		changed, _ := json.Marshal(value)
		if _, err := decodeWindowsRelayV2BrokerCheckpoint(append(changed, '\n'), key); err == nil {
			t.Fatalf("accepted changed %s", field)
		}
	}
	retry := checkpoint
	retry.ReceiptSHA256 = strings.Repeat("5", 64)
	if !sameWindowsRelayV2BrokerCheckpointScope(checkpoint, retry) {
		t.Fatal("exact physical retry was rejected because nonce changed")
	}
	retry.MaxEnvelope = "1025"
	if sameWindowsRelayV2BrokerCheckpointScope(checkpoint, retry) {
		t.Fatal("changed physical config accepted as retry")
	}
}
