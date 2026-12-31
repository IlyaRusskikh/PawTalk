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

func TestWindowsCommunityDisclosureBundleReasonsAreBoundedAndRedacted(t *testing.T) {
	if got := (*windowsRelayResidentOwner)(nil).communityDisclosureBundleDiagnostic(t.Context());
		string(got) != string(windowsCommunityDisclosureBundleFailure(windowsCommunityDisclosureBundleHostUnavailable)) {
		t.Fatal("missing Host returned an unbounded or successful bundle")
	}
	binding := windowsRelayWorkerBinding{Project: "pawtalk-012345abcdef",
		RelayID: strings.Repeat("3", 64), Generation: strings.Repeat("4", 64),
		RuntimeID: strings.Repeat("5", 32)}
	scope := windowsCommunityDisclosureScope{Project: binding.Project, ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: binding.RelayID,
		GenerationID: binding.Generation}
	head := &windowsCommunityDisclosureHead{Sequence: 1, OperationID: strings.Repeat("6", 64),
		AuthorityDigest: strings.Repeat("7", 64)}
	record := windowsCommunityDisclosureRecord{Phase: "armed", Scope: scope}
	if got := windowsCommunityDisclosureBundleStateReason(record, binding); got != windowsCommunityDisclosureBundleArmed {
		t.Fatalf("armed phase hidden or accepted: %s", got)
	}
	record.Phase, record.Committed, record.RuntimeID = "clean", head, strings.Repeat("8", 32)
	if got := windowsCommunityDisclosureBundleStateReason(record, binding); got != windowsCommunityDisclosureBundleRuntimeMismatch {
		t.Fatalf("clean runtime mismatch hidden or accepted: %s", got)
	}
	record.RuntimeID = binding.RuntimeID
	if got := windowsCommunityDisclosureBundleStateReason(record, binding); got != "" {
		t.Fatalf("valid clean phase rejected: %s", got)
	}
	record.Scope.GenerationID = strings.Repeat("9", 64)
	if got := windowsCommunityDisclosureBundleStateReason(record, binding); got != windowsCommunityDisclosureBundleScopeMismatch {
		t.Fatalf("foreign generation accepted: %s", got)
	}
	for _, reason := range windowsCommunityDisclosureBundleHostReasons {
		wire := windowsCommunityDisclosureBundleFailure(reason)
		if len(wire) == 0 || strings.Contains(string(wire), scope.ServerID) ||
			strings.Contains(string(wire), scope.CutoverDigest) || strings.Contains(string(wire), binding.RelayID) {
			t.Fatalf("diagnostic exposed scope for %s", reason)
		}
		if bundle, got := windowsCommunityDisclosureBundleCLIResult(string(wire)); bundle != "" || got != reason {
			t.Fatalf("diagnostic became a successful bundle: %s", reason)
		}
	}
	if bundle, reason := windowsCommunityDisclosureBundleCLIResult(`{"status":"unavailable","reason":"B38_BUNDLE_ARMED","scope":"secret"}`); bundle != "" || reason != windowsCommunityDisclosureBundleInvalidResponse {
		t.Fatal("diagnostic with added fields was accepted")
	}
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 7
	valid, err := windowsCommunityDisclosurePublicBundle(scope,
		ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if bundle, reason := windowsCommunityDisclosureBundleCLIResult(string(valid)); bundle != string(valid) || reason != "" {
		t.Fatal("unchanged valid public bundle was rejected")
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
