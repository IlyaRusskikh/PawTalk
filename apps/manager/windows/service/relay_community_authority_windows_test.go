package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestWindowsRelayCommunityAuthoritySessionRequiresExactRuntimeAndLivePeer(t *testing.T) {
	binding := windowsRelayWorkerBinding{Project: "pawtalk-123456789abc", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	runtimeID := strings.Repeat("d", 64)
	forwarded := 0
	session, err := newWindowsRelayCommunityAuthoritySession(runtimeID, binding, "",
		func(_ context.Context, request []byte, live func() bool) ([]byte, error) {
			if !live() || string(request) != `{"operation":"observe"}` {
				t.Fatal("foreign or dead authority request reached worker")
			}
			forwarded++
			return []byte(`{"mac":"` + strings.Repeat("f", 64) + `"}`), nil
		})
	if err != nil {
		t.Fatal(err)
	}
	defer session.clear()
	if _, err := session.handle(t.Context(), []byte(`{"operation":"observe"}`), func() bool { return true }); err == nil {
		t.Fatal("authority request was forwarded before exact bootstrap")
	}
	request := []byte(`{"operation":"bootstrap","runtimeInstanceID":"` + runtimeID + `"}`)
	reply, err := session.handle(t.Context(), request, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		SchemaVersion     string                    `json:"schemaVersion"`
		RuntimeInstanceID string                    `json:"runtimeInstanceID"`
		Binding           windowsRelayWorkerBinding `json:"binding"`
		Genesis           string                    `json:"genesis"`
		Native            bool                      `json:"native,omitempty"`
		Secret            string                    `json:"secret"`
	}
	if json.Unmarshal(reply, &decoded) != nil || decoded.SchemaVersion != "1" || decoded.Native ||
		decoded.RuntimeInstanceID != runtimeID || decoded.Binding != binding || decoded.Genesis != "" ||
		!windowsRelayLaunchHex(decoded.Secret, 64) || decoded.Secret == strings.Repeat("0", 64) {
		t.Fatal("incorrect ordinary Host bootstrap")
	}
	if _, err := session.handle(t.Context(), request, func() bool { return true }); err == nil {
		t.Fatal("same runtime received a second transport secret")
	}
	for _, altered := range [][]byte{
		bytes.Replace(request, []byte(runtimeID), []byte(strings.Repeat("e", 64)), 1),
		append(bytes.Clone(request[:len(request)-1]), []byte(`,"extra":true}`)...),
		[]byte(`{"runtimeInstanceID":"` + runtimeID + `","operation":"bootstrap"}`),
	} {
		if _, err := session.handle(t.Context(), altered, func() bool { return true }); err == nil {
			t.Fatal("accepted altered bootstrap")
		}
	}
	if _, err := session.handle(t.Context(), request, func() bool { return false }); err == nil {
		t.Fatal("released secret to dead peer")
	}
	answer, err := session.handle(t.Context(), []byte(`{"operation":"observe"}`), func() bool { return true })
	if err != nil || len(answer) == 0 || forwarded != 1 {
		t.Fatalf("signed request was not forwarded: %q, %v, calls=%d", answer, err, forwarded)
	}
	session.clear()
	if _, err := session.handle(t.Context(), request, func() bool { return true }); err == nil {
		t.Fatal("cleared session key was reused")
	}
}

func TestWindowsRelayNativeCommunityBootstrapIdentifiesNativeMode(t *testing.T) {
	binding := windowsRelayWorkerBinding{Project: "pawtalk-123456789abc", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	runtimeID := strings.Repeat("d", 64)
	session, err := newWindowsRelayCommunityAuthoritySession(runtimeID, binding, "",
		func(context.Context, []byte, func() bool) ([]byte, error) {
			return nil, errWindowsRelayCommunityAuthority
		})
	if err != nil {
		t.Fatal(err)
	}
	defer session.clear()
	session.native = true
	session.disclosureIssuerKey = strings.Repeat("A", 43)
	session.friendDecisionIssuerKey = strings.Repeat("B", 43)
	session.disclosureMigrationID = strings.Repeat("4", 64)
	session.disclosure = &windowsCommunityDisclosureBootPlan{Scope: windowsCommunityDisclosureScope{
		Project: binding.Project, ServerID: strings.Repeat("1", 32), CutoverDigest: strings.Repeat("2", 64),
		RelayID: binding.RelayID, GenerationID: binding.Generation}, OperationID: strings.Repeat("3", 64)}
	reply, err := session.handle(t.Context(), []byte(`{"operation":"bootstrap","runtimeInstanceID":"`+runtimeID+`"}`),
		func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		SchemaVersion                 string                              `json:"schemaVersion"`
		Native                        bool                                `json:"native"`
		CommunityDisclosure           *windowsCommunityDisclosureBootPlan `json:"communityDisclosure"`
		IssuerPublicKey               string                              `json:"communityDisclosureIssuerPublicKey"`
		FriendDecisionIssuerPublicKey string                              `json:"friendDecisionIssuerPublicKey"`
		MigrationOperationID          string                              `json:"communityDisclosureMigrationOperationId"`
	}
	if json.Unmarshal(reply, &decoded) != nil || decoded.SchemaVersion != "2" || !decoded.Native ||
		decoded.CommunityDisclosure == nil || *decoded.CommunityDisclosure != *session.disclosure ||
		decoded.IssuerPublicKey != session.disclosureIssuerKey ||
		decoded.FriendDecisionIssuerPublicKey != session.friendDecisionIssuerKey ||
		decoded.MigrationOperationID != session.disclosureMigrationID {
		t.Fatal("native Host bootstrap did not identify native mode")
	}
}

func TestWindowsRelayCapacityObservationValidatesSCCommandLink(t *testing.T) {
	binding := windowsRelayWorkerBinding{RelayID: strings.Repeat("a", 64), Generation: strings.Repeat("b", 64)}
	command := map[string]string{"wireVersion": "1", "commandRevision": "1", "operationID": strings.Repeat("1", 64),
		"desiredState": "DRAIN", "hostAuthorityID": strings.Repeat("2", 64), "authorityEpoch": strings.Repeat("3", 64),
		"hostAuthorityHead": strings.Repeat("4", 64), "relayID": binding.RelayID, "relayGeneration": binding.Generation,
		"capacityRevision": "1", "policyDigest": strings.Repeat("5", 64), "runtimeInstanceID": strings.Repeat("6", 64), "sessionNonce": strings.Repeat("7", 64)}
	const domain = "pawtalk/relay-capacity/command/v1"
	commandDigest := func() string {
		rawCommand, _ := json.Marshal(command)
		frame := binary.BigEndian.AppendUint32(nil, uint32(len(domain)))
		frame = append(frame, domain...)
		frame = binary.BigEndian.AppendUint32(frame, uint32(len(rawCommand)))
		frame = append(frame, rawCommand...)
		digest := sha256.Sum256(frame)
		return hex.EncodeToString(digest[:])
	}
	s := map[string]string{"schemaVersion": "1", "hostAuthorityID": command["hostAuthorityID"], "authorityEpoch": command["authorityEpoch"],
		"relayID": binding.RelayID, "relayGeneration": binding.Generation, "capacityRevision": "1", "policyDigest": command["policyDigest"],
		"capacityHeadDigest": strings.Repeat("8", 64)}
	c := map[string]any{"commandRevision": "1", "commandDigest": commandDigest(), "command": command}
	build := func() []byte {
		raw, _ := json.Marshal(map[string]any{"wireVersion": "2", "f": map[string]string{"revision": "1", "operation": strings.Repeat("9", 64), "digest": strings.Repeat("4", 64)}, "schema": "POPULATED", "s": s, "c": c})
		return raw
	}
	if !validWindowsRelayCapacityObservation(build(), binding) {
		t.Fatal("valid S/C observation denied")
	}
	if validWindowsRelayCapacityObservation([]byte(strings.Replace(string(build()), `"wireVersion":"2"`, `"wireVersion":"1"`, 1)), binding) {
		t.Fatal("obsolete observation version accepted")
	}
	for _, schema := range []string{"ABSENT", "EMPTY"} {
		empty, _ := json.Marshal(map[string]any{"wireVersion": "2", "f": map[string]string{
			"revision": "1", "operation": strings.Repeat("9", 64), "digest": strings.Repeat("4", 64)},
			"schema": schema, "s": nil, "c": nil})
		if !validWindowsRelayCapacityObservation(empty, binding) {
			t.Fatalf("valid %s schema observation denied", schema)
		}
	}
	for _, schema := range []string{"ABSENT", "EMPTY"} {
		candidate := strings.Replace(string(build()), `"schema":"POPULATED"`, `"schema":"`+schema+`"`, 1)
		if validWindowsRelayCapacityObservation([]byte(candidate), binding) {
			t.Fatal("populated S/C accepted with empty schema state")
		}
	}
	command["hostAuthorityHead"] = strings.Repeat("f", 64)
	c["commandDigest"] = commandDigest()
	if !validWindowsRelayCapacityObservation(build(), binding) {
		t.Fatal("historical C was discarded before Host lineage verification")
	}
	command["hostAuthorityHead"] = strings.Repeat("4", 64)
	c["commandDigest"] = commandDigest()
	s["policyDigest"] = strings.Repeat("0", 64)
	if validWindowsRelayCapacityObservation(build(), binding) {
		t.Fatal("divergent S/C accepted")
	}
	s["policyDigest"] = command["policyDigest"]
	c["commandDigest"] = strings.Repeat("0", 64)
	if validWindowsRelayCapacityObservation(build(), binding) {
		t.Fatal("false command digest accepted")
	}
	delete(command, "sessionNonce")
	command["unrecognizedField"] = strings.Repeat("7", 64)
	c["commandDigest"] = commandDigest()
	if validWindowsRelayCapacityObservation(build(), binding) {
		t.Fatal("command with a substituted field accepted")
	}
}

func TestWindowsRelayCapacityObservationMACMatchesServerVector(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	if got := windowsRelayCapacityObservationMAC(key, strings.Repeat("ab", 32), []byte("test")); got != "f09dbbe91d1d49f934f9726dc8609ac7f5388b61c5ed1a4b4ed636ac00b5e301" {
		t.Fatalf("wire MAC %s", got)
	}
}

func TestWindowsRelayCommunityCapacityObservationChallengeIsOneUse(t *testing.T) {
	binding := windowsRelayWorkerBinding{Project: "pawtalk-123456789abc", RelayID: strings.Repeat("a", 64), Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	runtimeID := strings.Repeat("d", 64)
	forwarded := 0
	session, err := newWindowsRelayCommunityAuthoritySession(runtimeID, binding, "", func(_ context.Context, _ []byte, _ func() bool) ([]byte, error) {
		forwarded++
		return nil, errWindowsRelayCommunityAuthority
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.clear()
	if _, err := session.handle(t.Context(), []byte(`{"operation":"bootstrap","runtimeInstanceID":"`+runtimeID+`"}`), func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	challenge, err := session.handle(t.Context(), []byte(`{"operation":"capacity-challenge"}`), func() bool { return true })
	var ticket struct {
		Operation string `json:"operation"`
		Nonce     string `json:"nonce"`
		RuntimeID string `json:"runtimeID"`
	}
	if err != nil || json.Unmarshal(challenge, &ticket) != nil || ticket.RuntimeID != runtimeID || !windowsRelayLaunchHex(ticket.Nonce, 64) {
		t.Fatal("no exact challenge")
	}
	observation := []byte(`{"wireVersion":"2","f":{"revision":"1","operation":"` + strings.Repeat("e", 64) + `","digest":"` + strings.Repeat("f", 64) + `"},"schema":"ABSENT","s":null,"c":null}`)
	policy := &windowsRelayCapacityPolicySnapshot{seenAt: time.Now(),
		f: windowsRelaySchemaObservation{state: "ABSENT", revision: "1",
			operation: strings.Repeat("e", 64), digest: strings.Repeat("f", 64)},
		policyDigest: strings.Repeat("a", 64)}
	session.policySnapshot.Store(policy)
	frame := windowsRelayCapacityObservationFrame{Operation: "capacity-observe", Nonce: ticket.Nonce, Observation: observation, MAC: windowsRelayCapacityObservationMAC(session.secret, ticket.Nonce, observation)}
	request, _ := json.Marshal(frame)
	if reply, err := session.handle(t.Context(), request, func() bool { return true }); err != nil || !bytes.Contains(reply, []byte("capacity-observed")) {
		t.Fatalf("valid observation: %q, %v", reply, err)
	}
	if !bytes.Equal(session.capacityObserved, observation) ||
		session.capacityObservedNonce != ticket.Nonce || forwarded != 0 {
		t.Fatal("observation was forwarded or changed")
	}
	witness := session.capacityWitness.Load()
	if witness == nil || witness.snapshot == nil || witness.snapshot.f.state != "ABSENT" || witness.policy != policy {
		t.Fatal("completed F observation did not publish a paired witness")
	}
	if _, err := session.handle(t.Context(), request, func() bool { return true }); err == nil {
		t.Fatal("replayed observation")
	}
	newChallenge, err := session.handle(t.Context(), []byte(`{"operation":"capacity-challenge"}`), func() bool { return true })
	if err != nil || json.Unmarshal(newChallenge, &ticket) != nil {
		t.Fatal(err)
	}
	if session.capacityObservedNonce != "" {
		t.Fatal("new challenge retained the prior proof observation")
	}
	if session.capacitySnapshot.Load() != nil || session.capacityWitness.Load() != witness {
		t.Fatal("refresh did not preserve only the last completed witness")
	}
	session.policySnapshot.Store(&windowsRelayCapacityPolicySnapshot{seenAt: time.Now(), f: policy.f})
	if session.capacityWitness.Load().policy != policy {
		t.Fatal("policy refresh changed the completed witness before the next F observation")
	}
	frame.Nonce = ticket.Nonce
	frame.MAC = windowsRelayCapacityObservationMAC(session.secret, ticket.Nonce, observation)
	request, _ = json.Marshal(frame)
	session.capacityIssued = time.Now().Add(-6 * time.Second)
	if _, err := session.handle(t.Context(), request, func() bool { return true }); err == nil {
		t.Fatal("stale challenge")
	}
	if _, err := session.handle(t.Context(), []byte(`{"operation":"capacity-challenge","extra":true}`), func() bool { return true }); err == nil || forwarded != 0 {
		t.Fatal("malformed capacity request reached worker")
	}
	session.clear()
	if session.capacityWitness.Load() != nil {
		t.Fatal("released session retained a capacity witness")
	}
}
