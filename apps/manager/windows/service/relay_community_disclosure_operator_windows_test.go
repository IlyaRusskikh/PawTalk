//go:build windows

package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestWindowsCommunityDisclosureBundleIsStrictIndependentPin(t *testing.T) {
	scope := windowsCommunityDisclosureScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 7
	public := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	actual, err := windowsCommunityDisclosurePublicBundle(scope, public)
	if err != nil {
		t.Fatal(err)
	}
	keyID := sha256.Sum256(public)
	expected := `{"version":1,"scope":{"project":"` + scope.Project + `","serverId":"` + scope.ServerID +
		`","cutoverDigest":"` + scope.CutoverDigest + `","relayId":"` + scope.RelayID +
		`","generationId":"` + scope.GenerationID + `"},"publicKey":"` +
		base64.RawURLEncoding.EncodeToString(public) + `","issuerKeyId":"` + hex.EncodeToString(keyID[:]) + `"}`
	if string(actual) != expected {
		t.Fatalf("Client bundle contract changed: %s", actual)
	}
	if _, err := windowsCommunityDisclosurePublicBundle(scope, public[:31]); err == nil {
		t.Fatal("short issuer key exported")
	}
}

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
	migration := command
	migration.Action = "migrate"
	migrationWire, _ := json.Marshal(migration)
	if parsed, ok := parseWindowsCommunityDisclosureArmCommand(string(migrationWire)); !ok || parsed != migration {
		t.Fatal("valid exact migration command rejected")
	}
	if _, err := (*windowsRelayResidentOwner)(nil).armCommunityDisclosure(t.Context(),
		string(migrationWire), func() bool { return true }); err == nil {
		t.Fatal("migration accepted without resident Host")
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

func TestWindowsCommunityDisclosureMigrationIntentRejectsRewrites(t *testing.T) {
	intent := windowsCommunityDisclosureMigrationIntent{Schema: 1,
		Scope: windowsCommunityDisclosureScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
			CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)},
		OperationID: strings.Repeat("5", 64),
		ExpectedHead: windowsCommunityDisclosureHead{Sequence: 7, OperationID: strings.Repeat("6", 64),
			AuthorityDigest: strings.Repeat("7", 64)}}
	wire, _ := json.Marshal(intent)
	if parsed, err := decodeWindowsCommunityDisclosureMigration(wire); err != nil || parsed != intent {
		t.Fatal("exact migration intent rejected")
	}
	for _, altered := range [][]byte{append([]byte(" "), wire...),
		[]byte(strings.Replace(string(wire), `"schema":1`, `"schema":1,"schema":1`, 1)),
		[]byte(strings.Replace(string(wire), intent.OperationID, strings.Repeat("Z", 64), 1))} {
		if _, err := decodeWindowsCommunityDisclosureMigration(altered); err == nil {
			t.Fatal("rewritten migration intent accepted")
		}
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
