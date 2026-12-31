//go:build windows

package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"pawtalk/manager-host/relayfloor"
)

func TestWindowsProtectedResetRetainsBansAcrossGeneration(t *testing.T) {
	key, marker, raw, old, digest := testWindowsRelayDenyPolicyFixture(t)
	project := "pawtalk-" + strings.Repeat("a", 12)
	relayID, previous := strings.Repeat("b", 64), strings.Repeat("c", 64)
	generation := strings.Repeat("1", 64)
	doc, err := decodeWindowsRelayDenyPolicyDocument(key, marker, raw, project, relayID, previous)
	if err != nil {
		t.Fatal(err)
	}
	prior := windowsRelayDenyTransitionHead{Revision: 1, Operation: old.operation, Digest: old.digest}
	head := windowsRelayDenyTransitionHead{Revision: 1, Operation: strings.Repeat("2", 64), Digest: strings.Repeat("3", 64)}
	if changed, err := doc.stageGenerationReset(previous, generation, prior, head, digest); err != nil || !changed {
		t.Fatalf("stage: changed=%v err=%v", changed, err)
	}
	staged, err := doc.encode()
	if err != nil {
		t.Fatal(err)
	}
	doc, err = decodeWindowsRelayDenyPolicyDocument(key, marker, staged, project, relayID, previous)
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := doc.stageGenerationReset(previous, generation, prior, head, digest); err != nil || changed {
		t.Fatalf("exact stage retry: changed=%v err=%v", changed, err)
	}
	if changed, err := doc.commitGenerationReset(previous, generation, prior, head, digest); err != nil || !changed {
		t.Fatalf("commit: changed=%v err=%v", changed, err)
	}
	committed, err := doc.encode()
	if err != nil {
		t.Fatal(err)
	}
	doc, err = decodeWindowsRelayDenyPolicyDocument(key, marker, committed, project, relayID, generation)
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := doc.commitGenerationReset(previous, generation, prior, head, digest); err != nil || changed {
		t.Fatalf("exact commit retry: changed=%v err=%v", changed, err)
	}
	if doc.state["generation"] != generation || doc.state["pending"] != nil || len(doc.rows) != 1 ||
		doc.rows[0].([]any)[1] != true {
		t.Fatal("protected ban did not survive the new generation")
	}
}

func TestWindowsProtectedResetRejectsMissingOrChangedPolicy(t *testing.T) {
	key, marker, raw, old, digest := testWindowsRelayDenyPolicyFixture(t)
	project := "pawtalk-" + strings.Repeat("a", 12)
	relayID, previous := strings.Repeat("b", 64), strings.Repeat("c", 64)
	generation := strings.Repeat("1", 64)
	prior := windowsRelayDenyTransitionHead{Revision: 1, Operation: old.operation, Digest: old.digest}
	head := windowsRelayDenyTransitionHead{Revision: 1, Operation: strings.Repeat("2", 64), Digest: strings.Repeat("3", 64)}
	newDoc := func() windowsRelayDenyPolicyDocument {
		doc, err := decodeWindowsRelayDenyPolicyDocument(key, marker, raw, project, relayID, previous)
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	for name, mutate := range map[string]func(*windowsRelayDenyPolicyDocument){
		"wrong digest":      func(_ *windowsRelayDenyPolicyDocument) {},
		"wrong predecessor": func(d *windowsRelayDenyPolicyDocument) { d.state["head"] = windowsRelayDenyPolicyHeadMap(head) },
		"foreign pending": func(d *windowsRelayDenyPolicyDocument) {
			d.state["pending"] = map[string]any{"generation": strings.Repeat("4", 64)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			doc := newDoc()
			mutate(&doc)
			selectedDigest := digest
			if name == "wrong digest" {
				selectedDigest = strings.Repeat("5", 64)
			}
			if changed, err := doc.stageGenerationReset(previous, generation, prior, head, selectedDigest); err == nil || changed {
				t.Fatalf("changed=%v err=%v", changed, err)
			}
		})
	}
	doc := newDoc()
	if changed, err := doc.commitGenerationReset(previous, generation, prior, head, digest); err == nil || changed || doc.state["pending"] != nil {
		t.Fatal("commit invented a missing protected stage")
	}
}

func TestWindowsProtectedResetRequiresExactQuarantinedNativeFloor(t *testing.T) {
	old := windowsRelayDenyTransitionHead{Revision: 7, Operation: strings.Repeat("a", 64), Digest: strings.Repeat("b", 64)}
	head := windowsRelayDenyTransitionHead{Revision: 1, Operation: strings.Repeat("c", 64), Digest: strings.Repeat("d", 64)}
	scope := windowsRelayProtectedResetScope{Project: "pawtalk-" + strings.Repeat("1", 12),
		RelayID: strings.Repeat("2", 64), PreviousGeneration: strings.Repeat("3", 64),
		Generation: strings.Repeat("4", 64), RuntimeID: strings.Repeat("7", 32), PreviousHead: old, Head: head,
		PolicyDigest: strings.Repeat("5", 64), Proposal: strings.Repeat("6", 64)}
	if !scope.valid() {
		t.Fatal("fixture scope invalid")
	}
	q := true
	floor := relayfloor.Floor{Schema: 2, Project: scope.Project, MinimumProtocol: 3,
		Authority: relayfloor.Authority{RelayID: scope.RelayID, Generation: scope.PreviousGeneration,
			Committed: old.floor(), Quarantined: &q}}
	if !scope.matchesFloor(&floor, relayfloor.StageReset) || scope.matchesFloor(&floor, relayfloor.AuthorizeReset) {
		t.Fatal("reset stages accepted the wrong Host phase")
	}
	staged, err := relayfloor.Plan(mustJSON(t, floor), scope.command(relayfloor.StageReset))
	if err != nil {
		t.Fatal(err)
	}
	floor, err = relayfloor.Decode(staged)
	if err != nil || !scope.matchesFloor(&floor, relayfloor.AuthorizeReset) {
		t.Fatal("exact ready permit denied")
	}
	issued, err := relayfloor.Plan(staged, scope.command(relayfloor.AuthorizeReset))
	if err != nil {
		t.Fatal(err)
	}
	floor, err = relayfloor.Decode(issued)
	if err != nil || !scope.matchesFloor(&floor, relayfloor.CommitReset) {
		t.Fatal("exact issued permit denied")
	}
	finished, err := relayfloor.Plan(issued, scope.command(relayfloor.CommitReset))
	if err != nil {
		t.Fatal(err)
	}
	floor, err = relayfloor.Decode(finished)
	if err != nil || !scope.matchesFloor(&floor, relayfloor.CommitReset) {
		t.Fatal("exact committed retry denied")
	}
	for _, protocol := range []int{4, 5} {
		floor.MinimumProtocol = protocol
		if scope.matchesFloor(&floor, relayfloor.CommitReset) {
			t.Fatalf("accepted protocol %d committed retry without a qualified reset contract", protocol)
		}
	}
	floor.MinimumProtocol = 2
	if scope.matchesFloor(&floor, relayfloor.CommitReset) {
		t.Fatal("legacy floor accepted")
	}
	floor.MinimumProtocol = 3
	floor.Authority.Committed.Digest = strings.Repeat("e", 64)
	if scope.matchesFloor(&floor, relayfloor.CommitReset) {
		t.Fatal("changed Host head accepted")
	}
	before := mustJSON(t, relayfloor.Floor{Schema: 2, Project: scope.Project, MinimumProtocol: 3,
		Authority: relayfloor.Authority{RelayID: scope.RelayID, Generation: scope.PreviousGeneration,
			Committed: old.floor(), Quarantined: &q}})
	op, err := scope.operation(relayfloor.StageReset)
	if err != nil {
		t.Fatal(err)
	}
	retry := scope
	retry.RuntimeID = strings.Repeat("8", 32)
	retryOperation, err := retry.operation(relayfloor.StageReset)
	if err != nil || retryOperation != op {
		t.Fatal("worker restart changed the durable Host operation identity")
	}
	command := scope.command(relayfloor.StageReset)
	intent := windowsRelayFloorLineageRecord{Phase: "INTENT", Operation: op,
		Command: &command, BeforeRaw: before}
	snapshot := windowsRelayFloorSnapshot{raw: staged, state: windowsRelayFloorIntentAfter,
		records: []windowsRelayFloorLineageRecord{intent}}
	if selected, err := scope.beforeFloor(snapshot, relayfloor.StageReset); err != nil || string(selected) != string(before) {
		t.Fatal("exact native intent was not recoverable")
	}
	snapshot.records[0].Operation = strings.Repeat("f", 64)
	if _, err := scope.beforeFloor(snapshot, relayfloor.StageReset); err == nil {
		t.Fatal("foreign native intent was accepted")
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestWindowsProtectedResetPagesRejectStaleCursor(t *testing.T) {
	rows := make([]any, 19)
	for i := range rows {
		rows[i] = []any{fmt.Sprintf("%064x", i+1), i%2 == 0, i + 1, 100 + i}
	}
	doc := windowsRelayDenyPolicyDocument{state: map[string]any{"pending": map[string]any{"generation": "new"}}, rows: rows}
	first, next, err := doc.generationResetPage(nil)
	if err != nil || len(first) != 16 || next == nil || *next != rows[15].([]any)[0] {
		t.Fatal("first protected page mismatch")
	}
	last, end, err := doc.generationResetPage(next)
	if err != nil || len(last) != 3 || end != nil {
		t.Fatal("last protected page mismatch")
	}
	wrong := rows[14].([]any)[0].(string)
	if _, _, err := doc.generationResetPage(&wrong); err == nil {
		t.Fatal("unaligned cursor accepted")
	}
	unknown := strings.Repeat("f", 64)
	if _, _, err := doc.generationResetPage(&unknown); err == nil {
		t.Fatal("unknown cursor accepted")
	}
	doc.state["pending"] = nil
	if _, _, err := doc.generationResetPage(nil); err == nil {
		t.Fatal("page after policy commit accepted")
	}
}

func TestWindowsProtectedResetPageRequiresExactAuthenticatedScope(t *testing.T) {
	old := windowsRelayDenyTransitionHead{Revision: 7, Operation: strings.Repeat("a", 64), Digest: strings.Repeat("b", 64)}
	head := windowsRelayDenyTransitionHead{Revision: 1, Operation: strings.Repeat("c", 64), Digest: strings.Repeat("d", 64)}
	scope := windowsRelayProtectedResetScope{Project: "pawtalk-" + strings.Repeat("1", 12), RelayID: strings.Repeat("2", 64),
		PreviousGeneration: strings.Repeat("3", 64), Generation: strings.Repeat("4", 64),
		RuntimeID: strings.Repeat("5", 32), PreviousHead: old, Head: head,
		PolicyDigest: strings.Repeat("6", 64), Proposal: strings.Repeat("7", 64)}
	secret := [32]byte{1, 2, 3}
	workerNonce := strings.Repeat("8", 64)
	now := time.Now()
	request := windowsRelayProtectedResetPageRequest{windowsRelayWorkerBinding: windowsRelayWorkerBinding{
		Project: scope.Project, RelayID: scope.RelayID, Generation: scope.Generation, RuntimeID: scope.RuntimeID},
		Nonce: strings.Repeat("9", 64), Version: 1, IssuedAtMS: now.UnixMilli() - 100,
		ExpiresAtMS: now.UnixMilli() + 4000, PreviousGeneration: scope.PreviousGeneration,
		PreviousHead: old, Head: head, WorkerNonce: workerNonce, PolicyDigest: scope.PolicyDigest}
	fields := []string{scope.Project, scope.RelayID, scope.Generation, scope.RuntimeID, request.Nonce, "1",
		strconv.FormatInt(request.IssuedAtMS, 10), strconv.FormatInt(request.ExpiresAtMS, 10),
		scope.PolicyDigest, scope.PreviousGeneration}
	fields = append(fields, old.fields()...)
	fields = append(fields, head.fields()...)
	fields = append(fields, workerNonce, "")
	proof, err := windowsRelayHostFrameMAC(secret, windowsRelayProtectedResetPageRequestDomain, fields)
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(proof)
	pack := func() []byte {
		return mustJSON(t, struct {
			Operation string                                `json:"operation"`
			Request   windowsRelayProtectedResetPageRequest `json:"request"`
		}{"deny-policy-reset-page", request})
	}
	if _, _, err := verifyWindowsRelayProtectedResetPageRequest(pack(), scope, secret, workerNonce, now); err != nil {
		t.Fatal("authentic exact page denied", err)
	}
	foreign := strings.Repeat("e", 64)
	request.AfterProfileID = &foreign
	if _, _, err := verifyWindowsRelayProtectedResetPageRequest(pack(), scope, secret, workerNonce, now); err == nil {
		t.Fatal("cursor changed without a new signature")
	}
	request.AfterProfileID = nil
	request.PolicyDigest = strings.Repeat("f", 64)
	if _, _, err := verifyWindowsRelayProtectedResetPageRequest(pack(), scope, secret, workerNonce, now); err == nil {
		t.Fatal("policy digest changed without a new signature")
	}
}

func TestWindowsProtectedResetCommitRequiresSeededProof(t *testing.T) {
	old := windowsRelayDenyTransitionHead{Revision: 7, Operation: strings.Repeat("a", 64), Digest: strings.Repeat("b", 64)}
	head := windowsRelayDenyTransitionHead{Revision: 1, Operation: strings.Repeat("c", 64), Digest: strings.Repeat("d", 64)}
	scope := windowsRelayProtectedResetScope{Project: "pawtalk-" + strings.Repeat("1", 12), RelayID: strings.Repeat("2", 64),
		PreviousGeneration: strings.Repeat("3", 64), Generation: strings.Repeat("4", 64), RuntimeID: strings.Repeat("5", 32),
		PreviousHead: old, Head: head, PolicyDigest: strings.Repeat("6", 64), Proposal: strings.Repeat("7", 64)}
	secret, nonce := [32]byte{1, 2, 3}, strings.Repeat("8", 64)
	now := time.Now()
	request := windowsRelayProtectedResetCommitRequest{windowsRelayWorkerBinding: windowsRelayWorkerBinding{
		Project: scope.Project, RelayID: scope.RelayID, Generation: scope.Generation, RuntimeID: scope.RuntimeID},
		Nonce: strings.Repeat("9", 64), Version: 1, IssuedAtMS: now.UnixMilli() - 100, ExpiresAtMS: now.UnixMilli() + 4000,
		PreviousGeneration: scope.PreviousGeneration, PreviousHead: old, Head: head, WorkerNonce: nonce, PolicyDigest: scope.PolicyDigest}
	fields := []string{scope.Project, scope.RelayID, scope.Generation, scope.RuntimeID, request.Nonce, "1",
		strconv.FormatInt(request.IssuedAtMS, 10), strconv.FormatInt(request.ExpiresAtMS, 10), scope.PolicyDigest, scope.PreviousGeneration}
	fields = append(fields, old.fields()...)
	fields = append(fields, head.fields()...)
	fields = append(fields, nonce)
	proof, err := windowsRelayHostFrameMAC(secret, windowsRelayProtectedResetCommitRequestDomain, fields)
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(proof)
	frame := mustJSON(t, struct {
		Operation string                                  `json:"operation"`
		Request   windowsRelayProtectedResetCommitRequest `json:"request"`
	}{"deny-policy-reset-commit", request})
	permit, err := verifyWindowsRelayProtectedResetCommitRequest(frame, scope, secret, nonce, now)
	if err != nil {
		t.Fatal("authentic commit denied", err)
	}
	if _, err := permit.response(secret, windowsRelayProtectedResetCommitResponseDomain, now); err != nil {
		t.Fatal(err)
	}
	seeded, err := windowsRelayHostFrameMAC(secret, windowsRelayProtectedResetSeededDomain, fields)
	if err != nil {
		t.Fatal(err)
	}
	receipt := mustJSON(t, struct {
		Operation string `json:"operation"`
		MAC       string `json:"mac"`
	}{"seeded", hex.EncodeToString(seeded)})
	seededPermit, err := permit.verifySeeded(receipt, secret, now)
	if err != nil {
		t.Fatal("authentic seeded receipt denied", err)
	}
	if _, err := seededPermit.finalResponse(secret, now); err != nil {
		t.Fatal(err)
	}
	request.PolicyDigest = strings.Repeat("f", 64)
	frame = mustJSON(t, struct {
		Operation string                                  `json:"operation"`
		Request   windowsRelayProtectedResetCommitRequest `json:"request"`
	}{"deny-policy-reset-commit", request})
	if _, err := verifyWindowsRelayProtectedResetCommitRequest(frame, scope, secret, nonce, now); err == nil {
		t.Fatal("foreign policy accepted")
	}
	bad := mustJSON(t, struct {
		Operation string `json:"operation"`
		MAC       string `json:"mac"`
	}{"seeded", strings.Repeat("0", 64)})
	if _, err := permit.verifySeeded(bad, secret, now); err == nil {
		t.Fatal("forged seeded receipt accepted")
	}
	if _, err := seededPermit.finalResponse(secret, now.Add(6*time.Second)); err == nil {
		t.Fatal("expired final permit accepted")
	}
}
