//go:build windows

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func testWindowsRelaySchemaObservation(t *testing.T, session *windowsRelayCommunityAuthoritySession, state string) {
	t.Helper()
	live := func() bool { return true }
	challenge, err := session.handle(t.Context(), []byte(`{"operation":"capacity-challenge"}`), live)
	if err != nil {
		t.Fatal(err)
	}
	var ticket struct {
		Nonce string `json:"nonce"`
	}
	if json.Unmarshal(challenge, &ticket) != nil || !windowsRelayLaunchHex(ticket.Nonce, 64) {
		t.Fatal("missing signed-observation challenge")
	}
	observation, _ := json.Marshal(struct {
		WireVersion string `json:"wireVersion"`
		F           any    `json:"f"`
		Schema      string `json:"schema"`
		S           any    `json:"s"`
		C           any    `json:"c"`
	}{"2", map[string]string{"revision": "1", "operation": strings.Repeat("f", 64),
		"digest": strings.Repeat("0", 64)}, state, nil, nil})
	frame := windowsRelayCapacityObservationFrame{Operation: "capacity-observe", Nonce: ticket.Nonce,
		Observation: observation, MAC: windowsRelayCapacityObservationMAC(session.secret, ticket.Nonce, observation)}
	raw, _ := json.Marshal(frame)
	if _, err := session.handle(t.Context(), raw, live); err != nil {
		t.Fatal(err)
	}
}

func testWindowsRelaySchemaChallenge(t *testing.T, session *windowsRelayCommunityAuthoritySession) windowsRelaySchemaChallenge {
	t.Helper()
	reply, err := session.issueWindowsRelaySchemaChallenge(t.Context(),
		[]byte(`{"operation":"schema-challenge"}`), func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	var challenge windowsRelaySchemaChallenge
	if json.Unmarshal(reply, &challenge) != nil || !windowsRelayLaunchHex(challenge.SessionNonce, 64) ||
		!windowsRelayLaunchHex(challenge.ObservationDigest, 64) {
		t.Fatal("invalid schema challenge")
	}
	mac, err := windowsRelayHostFrameMAC(session.secret, windowsRelaySchemaChallengeDomain,
		windowsRelaySchemaChallengeFields(challenge))
	if err != nil || challenge.MAC != hex.EncodeToString(mac) {
		t.Fatal("schema challenge MAC does not bind observation and runtime")
	}
	return challenge
}

func testWindowsRelaySchemaRequest(t *testing.T, session *windowsRelayCommunityAuthoritySession,
	challenge windowsRelaySchemaChallenge, kind, prepared string) []byte {
	t.Helper()
	request := windowsRelaySchemaRequest{WireVersion: "1", Kind: kind,
		RuntimeInstanceID: challenge.RuntimeInstanceID, SessionNonce: challenge.SessionNonce,
		RequestNonce: strings.Repeat("1", 64), OperationID: strings.Repeat("c", 64),
		State: challenge.State, FRevision: challenge.FRevision, FOperation: challenge.FOperation,
		FDigest: challenge.FDigest, DDLDigest: windowsRelayCapacitySchemaDDL,
		PreparedDigest: prepared, ObservationDigest: challenge.ObservationDigest}
	mac, err := windowsRelayHostFrameMAC(session.secret, windowsRelaySchemaRequestDomain,
		windowsRelaySchemaRequestFields(request))
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(mac)
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestWindowsRelaySchemaWireSeparateChallengesAndJournalPhases(t *testing.T) {
	_, _, lease, identity, journal := testWindowsRelayCapacityFirstSchema(t)
	session, err := newWindowsRelayCommunityAuthoritySession(strings.Repeat("e", 64),
		windowsRelayWorkerBinding{Project: identity.record.Project, RelayID: strings.Repeat("a", 64),
			Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("d", 32)}, "",
		func(context.Context, []byte, func() bool) ([]byte, error) {
			return nil, errWindowsRelayCapacitySchemaWire
		})
	if err != nil {
		t.Fatal(err)
	}
	defer session.clear()
	if _, err := session.handle(t.Context(), []byte(`{"operation":"bootstrap","runtimeInstanceID":"`+session.runtimeID+`"}`),
		func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if _, err := session.issueWindowsRelaySchemaChallenge(t.Context(), []byte(`{"operation":"schema-challenge"}`),
		func() bool { return true }); err == nil {
		t.Fatal("schema challenge issued before signed F+ABSENT observation")
	}
	testWindowsRelaySchemaObservation(t, session, "ABSENT")
	challenge := testWindowsRelaySchemaChallenge(t, session)
	prepare := testWindowsRelaySchemaRequest(t, session, challenge, "SCHEMA_PREPARE", windowsRelaySchemaZeroDigest)
	claim, err := session.consumeWindowsRelaySchemaRequest(t.Context(), prepare, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	previous := session.capacitySnapshot.Load()
	if reply, err := session.handle(t.Context(), []byte(`{"operation":"capacity-challenge"}`),
		func() bool { return true }); err != nil || string(reply) != `{"operation":"capacity-busy"}` ||
		session.capacitySnapshot.Load() != previous {
		t.Fatal("in-flight schema claim allowed observation replacement")
	}
	if _, err := session.consumeWindowsRelaySchemaRequest(t.Context(), prepare, func() bool { return true }); err == nil {
		t.Fatal("schema challenge was reused")
	}
	allow := func(windowsRelayCapacitySchemaRecord) bool { return true }
	prepared, err := applyWindowsRelaySchemaClaim(journal, lease, claim, allow, allow)
	if err != nil || prepared.Phase != "SCHEMA_PREPARED" {
		t.Fatalf("Host did not durably prepare: %v", err)
	}
	response, err := session.signWindowsRelaySchemaResult(t.Context(), claim, prepared, func() bool { return true })
	if err != nil || !strings.Contains(string(response), `"SCHEMA_PREPARED"`) {
		t.Fatalf("Host did not return prepared digest: %s %v", response, err)
	}
	var preparedResponse windowsRelaySchemaResponse
	if json.Unmarshal(response, &preparedResponse) != nil ||
		preparedResponse.RuntimeInstanceID != session.runtimeID ||
		preparedResponse.SessionNonce != challenge.SessionNonce ||
		preparedResponse.RecordDigest != prepared.RecordDigest ||
		preparedResponse.Kind != "SCHEMA_PREPARED" {
		t.Fatal("prepared response lost bound wire fields")
	}
	preparedMAC, err := windowsRelayHostFrameMAC(session.secret, windowsRelaySchemaResponseDomain,
		windowsRelaySchemaResponseFields(preparedResponse))
	if err != nil || preparedResponse.MAC != hex.EncodeToString(preparedMAC) {
		t.Fatal("prepared response MAC does not bind returned record")
	}
	if _, err := session.issueWindowsRelaySchemaChallenge(t.Context(), []byte(`{"operation":"schema-challenge"}`),
		func() bool { return true }); err == nil {
		t.Fatal("old ABSENT observation reused after PREPARED")
	}
	// This is an isolated Host journal test. The separate Server writer test
	// must prove the real SQLite DDL before the EMPTY observation is admitted.
	testWindowsRelaySchemaObservation(t, session, "EMPTY")
	confirmChallenge := testWindowsRelaySchemaChallenge(t, session)
	if confirmChallenge.SessionNonce == challenge.SessionNonce {
		t.Fatal("CONFIRM reused PREPARE schema challenge")
	}
	confirm := testWindowsRelaySchemaRequest(t, session, confirmChallenge, "SCHEMA_CONFIRM", prepared.RecordDigest)
	confirmedClaim, err := session.consumeWindowsRelaySchemaRequest(t.Context(), confirm, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	confirmed, err := applyWindowsRelaySchemaClaim(journal, lease, confirmedClaim, allow, allow)
	if err != nil || confirmed.Phase != "SCHEMA_CONFIRMED" || confirmed.PreviousDigest != prepared.RecordDigest {
		t.Fatalf("Host did not durably confirm: %v", err)
	}
	response, err = session.signWindowsRelaySchemaResult(t.Context(), confirmedClaim, confirmed, func() bool { return true })
	if err != nil || !strings.Contains(string(response), `"SCHEMA_CONFIRMED"`) {
		t.Fatalf("Host did not return confirmed digest: %s %v", response, err)
	}
	var confirmedResponse windowsRelaySchemaResponse
	if json.Unmarshal(response, &confirmedResponse) != nil ||
		confirmedResponse.SessionNonce != confirmChallenge.SessionNonce ||
		confirmedResponse.SessionNonce == prepared.Session ||
		confirmedResponse.RecordDigest != confirmed.RecordDigest ||
		confirmedResponse.Kind != "SCHEMA_CONFIRMED" {
		t.Fatal("confirmed response reused PREPARE challenge or lost bound fields")
	}
	confirmedMAC, err := windowsRelayHostFrameMAC(session.secret, windowsRelaySchemaResponseDomain,
		windowsRelaySchemaResponseFields(confirmedResponse))
	if err != nil || confirmedResponse.MAC != hex.EncodeToString(confirmedMAC) {
		t.Fatal("confirmed response MAC does not bind returned record")
	}
}

func TestWindowsRelaySchemaWireRejectsChangedClaimAndConsumesNonce(t *testing.T) {
	_, _, _, identity, _ := testWindowsRelayCapacityFirstSchema(t)
	for _, variant := range []string{"foreign runtime", "foreign F", "wrong DDL", "wrong MAC", "wrong state", "duplicate field", "expired", "dead process"} {
		t.Run(variant, func(t *testing.T) {
			session, err := newWindowsRelayCommunityAuthoritySession(strings.Repeat("e", 64),
				windowsRelayWorkerBinding{Project: identity.record.Project, RelayID: strings.Repeat("a", 64),
					Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("d", 32)}, "",
				func(context.Context, []byte, func() bool) ([]byte, error) {
					return nil, errWindowsRelayCapacitySchemaWire
				})
			if err != nil {
				t.Fatal(err)
			}
			defer session.clear()
			if _, err := session.handle(t.Context(), []byte(`{"operation":"bootstrap","runtimeInstanceID":"`+session.runtimeID+`"}`),
				func() bool { return true }); err != nil {
				t.Fatal(err)
			}
			testWindowsRelaySchemaObservation(t, session, "ABSENT")
			challenge := testWindowsRelaySchemaChallenge(t, session)
			raw := testWindowsRelaySchemaRequest(t, session, challenge, "SCHEMA_PREPARE", windowsRelaySchemaZeroDigest)
			live := func() bool { return true }
			switch variant {
			case "foreign runtime":
				raw = []byte(strings.Replace(string(raw), session.runtimeID, strings.Repeat("9", 64), 1))
			case "foreign F":
				raw = []byte(strings.Replace(string(raw), strings.Repeat("f", 64), strings.Repeat("9", 64), 1))
			case "wrong DDL":
				raw = []byte(strings.Replace(string(raw), windowsRelayCapacitySchemaDDL, strings.Repeat("9", 64), 1))
			case "wrong MAC":
				raw = []byte(strings.Replace(string(raw), `"mac":"`, `"mac":"`+strings.Repeat("9", 64), 1))
			case "wrong state":
				raw = []byte(strings.Replace(string(raw), `"state":"ABSENT"`, `"state":"EMPTY"`, 1))
			case "duplicate field":
				raw = []byte(strings.Replace(string(raw), `"kind":"SCHEMA_PREPARE"`, `"kind":"SCHEMA_PREPARE","kind":"SCHEMA_PREPARE"`, 1))
			case "expired":
				session.schemaIssued = time.Now().Add(-4 * time.Second)
			case "dead process":
				live = func() bool { return false }
			}
			if _, err := session.consumeWindowsRelaySchemaRequest(t.Context(), raw, live); err == nil {
				t.Fatal("foreign schema request accepted")
			}
		})
	}
}
