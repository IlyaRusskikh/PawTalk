//go:build windows

package main

import (
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func testWindowsRelayCapacityCommittedSchema(t *testing.T) (*windowsRelayHostOperationLease,
	*windowsRelayCapacityHostIdentity, *windowsRelayCapacitySchemaJournal,
	*windowsRelayCapacityPolicyJournal, *windows.SID) {
	t.Helper()
	_, owner, lease, identity, schema := testWindowsRelayCapacityFirstSchema(t)
	record := windowsRelayCapacitySchemaRecord{RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), Operation: strings.Repeat("c", 64),
		Runtime: strings.Repeat("e", 64), Session: strings.Repeat("d", 64),
		FRevision: "1", FOperation: strings.Repeat("f", 64), FDigest: strings.Repeat("0", 64)}
	if err := schema.prepare(lease, record, func(windowsRelayCapacitySchemaRecord) bool { return true },
		func(windowsRelayCapacitySchemaRecord) bool { return true }); err != nil {
		t.Fatal(err)
	}
	_, prepared, err := schema.read()
	if err != nil || prepared == nil {
		t.Fatal(err)
	}
	if err := schema.confirm(lease, *prepared, func(windowsRelayCapacitySchemaRecord) bool { return true },
		func(windowsRelayCapacitySchemaRecord) bool { return true }); err != nil {
		t.Fatal(err)
	}
	j, err := initializeWindowsRelayCapacityPolicyJournal(lease, identity, schema, owner)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(j.key[:]) })
	return lease, identity, schema, j, owner
}

func TestWindowsRelayCapacityPolicyCommitRequiresLiveEvidence(t *testing.T) {
	lease, identity, schema, j, _ := testWindowsRelayCapacityCommittedSchema(t)
	base, _, _ := testWindowsRelayCapacityV2Records(t, j.key, false)
	limits := base["limits"].(map[string]any)
	plan := base["operatorPlan"].(map[string]any)
	relayID, generation := strings.Repeat("a", 64), strings.Repeat("b", 64)
	fOperation, fHead, operation := strings.Repeat("7", 64), strings.Repeat("3", 64), strings.Repeat("6", 64)
	commit := func(f func(string, string, string) bool, drained func(string) bool, op string) (string, error) {
		return j.commitAfterDrainedLocked(lease, identity, schema, relayID, generation,
			"1", fOperation, fHead, op, 0, limits, plan, f, drained)
	}
	if _, err := commit(func(string, string, string) bool { return false },
		func(string) bool { return true }, operation); err == nil {
		t.Fatal("unverified F wrote policy")
	}
	if _, err := commit(func(string, string, string) bool { return true },
		func(string) bool { return false }, operation); err == nil {
		t.Fatal("unverified DRAIN wrote policy")
	}
	if state, _, err := j.storageState(); err != nil || state != "EMPTY" {
		t.Fatalf("failed proof changed Host journals: %s %v", state, err)
	}
	verifiedF := func(revision, op, digest string) bool {
		return revision == "1" && op == fOperation && digest == fHead
	}
	verifiedDrain := func(digest string) bool { return windowsRelayCapacityRecordHex(digest, false) }
	digest, err := commit(verifiedF, verifiedDrain, operation)
	if err != nil || !windowsRelayCapacityRecordHex(digest, false) {
		t.Fatalf("verified Host commit failed: %v", err)
	}
	if state, revision, err := j.storageState(); err != nil || state != "READY" || revision != 1 {
		t.Fatalf("Host commit not ready: %s %d %v", state, revision, err)
	}
	if repeated, err := commit(verifiedF, verifiedDrain, operation); err != nil || repeated != digest {
		t.Fatalf("exact retry duplicated or changed policy: %s %v", repeated, err)
	}
	if _, err := commit(verifiedF, verifiedDrain, strings.Repeat("8", 64)); err == nil {
		t.Fatal("different operation reused committed capacity revision")
	}
	if _, err := j.commitAfterDrainedLocked(lease, identity, schema, relayID, generation,
		"1", fOperation, fHead, strings.Repeat("8", 64), 1, limits, nil,
		verifiedF, verifiedDrain); err == nil {
		t.Fatal("operator plan was omitted from a v2 policy transition")
	}
	if _, err := j.commitAfterDrainedLocked(lease, identity, schema, relayID, generation,
		"1", fOperation, strings.Repeat("9", 64), strings.Repeat("8", 64), 1, limits, plan,
		func(string, string, string) bool { return true }, verifiedDrain); err == nil {
		t.Fatal("same F revision accepted a divergent full head")
	}
	secondDigest, err := j.commitAfterDrainedLocked(lease, identity, schema, relayID, generation,
		"1", fOperation, fHead, strings.Repeat("8", 64), 1, limits, plan,
		verifiedF, verifiedDrain)
	if err != nil || secondDigest == digest {
		t.Fatalf("second Host policy transition failed: %v", err)
	}
	if state, revision, err := j.storageState(); err != nil || state != "READY" || revision != 2 {
		t.Fatalf("second Host policy is not ready: %s %d %v", state, revision, err)
	}
	if _, err := j.commitAfterDrainedLocked(lease, identity, schema, relayID, generation,
		"1", fOperation, fHead, operation, 2, limits, plan,
		verifiedF, verifiedDrain); err == nil {
		t.Fatal("old operation ID was reused for a new policy")
	}
	if _, err := j.commitAfterDrainedLocked(lease, identity, schema, strings.Repeat("9", 64), generation,
		"1", fOperation, fHead, operation, 1, limits, plan, verifiedF, verifiedDrain); err == nil {
		t.Fatal("foreign Relay used confirmed schema")
	}
	policies, err := j.read("policy")
	if err != nil || len(policies) != 2 {
		t.Fatalf("read P2: %v", err)
	}
	p2, err := windowsRelayCapacityDecodeRecord(policies[1])
	if err != nil {
		t.Fatal(err)
	}
	thirdOperation := strings.Repeat("9", 64)
	thirdDigest, err := windowsRelayCapacityNextPolicyDigest(identity.record, j, p2, 2, fHead, thirdOperation)
	if err != nil {
		t.Fatalf("propose P3: %v", err)
	}
	committedThird, err := j.commitAfterDrainedLocked(lease, identity, schema, relayID, generation,
		"1", fOperation, fHead, thirdOperation, 2, limits, plan, verifiedF, verifiedDrain)
	if err != nil || committedThird != thirdDigest {
		t.Fatalf("P3 differs from its proposed digest: %s %v", committedThird, err)
	}
	foreign := make(map[string]any, len(p2))
	for key, value := range p2 {
		foreign[key] = value
	}
	foreign["policyDigest"] = strings.Repeat("a", 64)
	if _, err := windowsRelayCapacityNextPolicyDigest(identity.record, j, foreign, 2, fHead,
		strings.Repeat("b", 64)); err == nil {
		t.Fatal("foreign predecessor proposed a new policy")
	}
}

func TestWindowsRelayCapacityPolicyCommitResumesExactPMAfterCrash(t *testing.T) {
	for _, boundary := range []string{"anchor", "policy", "witness"} {
		t.Run(boundary, func(t *testing.T) {
			lease, identity, schema, j, _ := testWindowsRelayCapacityCommittedSchema(t)
			base, _, _ := testWindowsRelayCapacityV2Records(t, j.key, false)
			limits := base["limits"].(map[string]any)
			plan := base["operatorPlan"].(map[string]any)
			fHead, fOperation, operation := strings.Repeat("3", 64), strings.Repeat("7", 64), strings.Repeat("6", 64)
			policy, err := windowsRelayCapacityMakePolicy(identity.record, strings.Repeat("a", 64),
				strings.Repeat("b", 64), fHead, "1", windowsRelayCapacityZeroDigest, operation,
				limits, plan, j.key)
			if err != nil {
				t.Fatal(err)
			}
			anchor, err := windowsRelayCapacityMakeAnchor(policy, "1", fOperation, fHead,
				windowsRelayCapacityZeroDigest, j.key)
			if err != nil {
				t.Fatal(err)
			}
			head, err := windowsRelayCapacityMakeHead(policy, j.key)
			if err != nil {
				t.Fatal(err)
			}
			witness, err := windowsRelayCapacityMakeWitness(policy, head, windowsRelayCapacityZeroDigest, j.key)
			if err != nil {
				t.Fatal(err)
			}
			for _, part := range []struct {
				kind string
				data map[string]any
			}{{"anchor", anchor}, {"policy", policy}, {"witness", witness}} {
				raw, _ := json.Marshal(part.data)
				if err := j.appendFrame(lease, part.kind, raw); err != nil {
					t.Fatal(err)
				}
				if part.kind == boundary {
					break
				}
			}
			if _, err := j.commitAfterDrainedLocked(lease, identity, schema,
				strings.Repeat("a", 64), strings.Repeat("b", 64), "1", fOperation, fHead,
				strings.Repeat("8", 64), 0, limits, plan,
				func(string, string, string) bool { return true },
				func(string) bool { return true }); err == nil {
				t.Fatal("foreign retry replaced pending Host operation")
			}
			if _, err := j.commitAfterDrainedLocked(lease, identity, schema,
				strings.Repeat("a", 64), strings.Repeat("b", 64), "1", fOperation, fHead,
				operation, 0, limits, plan, func(string, string, string) bool { return true },
				func(string) bool { return true }); err != nil {
				t.Fatalf("exact recovery after %s failed: %v", boundary, err)
			}
			if state, revision, err := j.storageState(); err != nil || state != "READY" || revision != 1 {
				t.Fatalf("recovery after %s: %s %d %v", boundary, state, revision, err)
			}
		})
	}
}
