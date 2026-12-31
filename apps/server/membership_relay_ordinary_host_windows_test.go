package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestRelayWindowsOrdinaryBootstrapRejectsReplayAndAmbiguousFields(t *testing.T) {
	runtimeID := strings.Repeat("d", 64)
	binding := relayHostBinding{Project: "pawtalk-123456789abc", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	record := relayWindowsOrdinaryBootstrap{SchemaVersion: "1", RuntimeInstanceID: runtimeID,
		Binding: binding, Secret: strings.Repeat("e", 64)}
	valid, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	parsed, key, err := decodeRelayWindowsOrdinaryBootstrap(valid, runtimeID)
	if err != nil || parsed.Binding != binding || key == [32]byte{} {
		t.Fatalf("valid exact-process bootstrap failed: %v", err)
	}
	record.SchemaVersion, record.Native = "2", true
	native, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _, err = decodeRelayWindowsOrdinaryBootstrap(native, runtimeID)
	if err != nil || !parsed.Native {
		t.Fatalf("native exact-process bootstrap failed: %v", err)
	}
	if parsed.FriendDecisionIssuerPublicKey != "" {
		t.Fatal("missing decision issuer silently provisioned")
	}
	record.FriendDecisionIssuerPublicKey = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	decisionNative, _ := json.Marshal(record)
	parsed, _, err = decodeRelayWindowsOrdinaryBootstrap(decisionNative, runtimeID)
	if err != nil || parsed.FriendDecisionIssuerPublicKey != record.FriendDecisionIssuerPublicKey {
		t.Fatal("native protected decision issuer was not preserved")
	}
	record.FriendDecisionIssuerPublicKey = "bad"
	foreignIssuer, _ := json.Marshal(record)
	if _, _, err := decodeRelayWindowsOrdinaryBootstrap(foreignIssuer, runtimeID); err == nil {
		t.Fatal("malformed foreign decision issuer accepted")
	}
	record.FriendDecisionIssuerPublicKey = ""
	legacyWithIssuer := relayWindowsOrdinaryBootstrap{SchemaVersion: "1", RuntimeInstanceID: runtimeID,
		Binding: binding, Secret: strings.Repeat("e", 64),
		FriendDecisionIssuerPublicKey: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}
	legacyWire, _ := json.Marshal(legacyWithIssuer)
	if _, _, err := decodeRelayWindowsOrdinaryBootstrap(legacyWire, runtimeID); err == nil {
		t.Fatal("legacy Host supplied a decision issuer")
	}
	operationID := strings.Repeat("f", 64)
	record.CommunityDisclosure = &communityDisclosureLaunchPlan{Scope: relayCommunityAuthorityScope{
		Project: binding.Project, ServerID: strings.Repeat("1", 32), CutoverDigest: strings.Repeat("2", 64),
		RelayID: binding.RelayID, GenerationID: binding.Generation}, OperationID: &operationID}
	disclosureNative, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _, err = decodeRelayWindowsOrdinaryBootstrap(disclosureNative, runtimeID)
	if err != nil || parsed.CommunityDisclosure == nil || parsed.CommunityDisclosure.Scope != record.CommunityDisclosure.Scope {
		t.Fatalf("protected genesis bootstrap refused: %v", err)
	}
	wrong := record
	wrong.CommunityDisclosure = &communityDisclosureLaunchPlan{Scope: record.CommunityDisclosure.Scope, OperationID: &operationID}
	wrong.CommunityDisclosure.Scope.GenerationID = strings.Repeat("3", 64)
	wrongWire, _ := json.Marshal(wrong)
	if _, _, err := decodeRelayWindowsOrdinaryBootstrap(wrongWire, runtimeID); err == nil {
		t.Fatal("foreign disclosure generation accepted in Host bootstrap")
	}
	for name, raw := range map[string][]byte{
		"foreign runtime": valid,
		"duplicate field": append(bytes.Clone(valid[:len(valid)-1]), []byte(`,"secret":"`+strings.Repeat("f", 64)+`"}`)...),
		"unknown field":   append(bytes.Clone(valid[:len(valid)-1]), []byte(`,"extra":true}`)...),
		"trailing object": append(bytes.Clone(valid), []byte(`{}`)...),
		"zero secret":     bytes.Replace(valid, []byte(strings.Repeat("e", 64)), []byte(strings.Repeat("0", 64)), 1),
		"native in v1":    bytes.Replace(valid, []byte(`"secret":`), []byte(`"native":true,"secret":`), 1),
		"v2 not native":   bytes.Replace(native, []byte(`"native":true`), []byte(`"native":false`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			claimed := runtimeID
			if name == "foreign runtime" {
				claimed = strings.Repeat("f", 64)
			}
			if _, _, err := decodeRelayWindowsOrdinaryBootstrap(raw, claimed); err == nil {
				t.Fatal("accepted stale or ambiguous bootstrap")
			}
		})
	}
}

func TestRelayWindowsOrdinaryRootRequiresManagedRoomLayout(t *testing.T) {
	root := filepath.Join(`C:\`, "ProgramData", "PawTalk")
	room := filepath.Join(root, "var", "lib", "pawtalk-data", "pawtalk-123456789abc")
	actual, ok := relayWindowsOrdinaryRoot(room)
	if !ok || !strings.EqualFold(actual, root) {
		t.Fatalf("managed room root = %q, %v", actual, ok)
	}
	if _, ok := relayWindowsOrdinaryRoot(filepath.Join(root, "other", "pawtalk-123456789abc")); ok {
		t.Fatal("unmanaged room supplied a Host root")
	}
}
