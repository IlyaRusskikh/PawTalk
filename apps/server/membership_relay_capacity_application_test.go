package main

import (
	"math"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func capacityApplicationPolicy() map[string]any {
	return map[string]any{
		"relayID":          "a" + relayCapacityZeroDigest[1:],
		"relayGeneration":  "b" + relayCapacityZeroDigest[1:],
		"policyDigest":     "c" + relayCapacityZeroDigest[1:],
		"capacityRevision": "2",
		"limits": map[string]any{
			"maxProfiles": "50", "maxConnections": "25",
			"maxAttachmentBytes": "2000000000", "maxQueuedBytes": "128000000",
			"messageTTLMs": "1209600000",
		},
	}
}

func TestRelayCapacitySnapshotRequiresEveryLimit(t *testing.T) {
	policy := capacityApplicationPolicy()
	snapshot, err := relayCapacitySnapshotFromPolicy(policy)
	if err != nil || snapshot.revision != 2 || snapshot.maxProfiles != 50 ||
		snapshot.maxConnections != 25 || snapshot.maxAttachmentBytes != 2000000000 ||
		snapshot.maxQueuedBytes != 128000000 || snapshot.messageTTL != 14*24*time.Hour {
		t.Fatalf("valid snapshot: %+v, %v", snapshot, err)
	}
	for _, field := range relayCapacityLimitFields {
		broken := capacityApplicationPolicy()
		delete(broken["limits"].(map[string]any), field)
		if _, err := relayCapacitySnapshotFromPolicy(broken); err == nil {
			t.Errorf("missing %s accepted", field)
		}
	}
	for _, value := range []any{"0", "050", "-1", "9007199254740992", float64(50)} {
		broken := capacityApplicationPolicy()
		broken["limits"].(map[string]any)["maxProfiles"] = value
		if _, err := relayCapacitySnapshotFromPolicy(broken); err == nil {
			t.Errorf("invalid profile bound %v accepted", value)
		}
	}
	broken := capacityApplicationPolicy()
	broken["limits"].(map[string]any)["messageTTLMs"] = "2592000001"
	if _, err := relayCapacitySnapshotFromPolicy(broken); err == nil {
		t.Fatal("retention above existing absolute ceiling accepted")
	}
}

func TestRelayCapacityTypingBudgetFromQualifiedOperatorPlan(t *testing.T) {
	plan, limits := testRelayCapacityOperatorPlan()
	legacy, err := relayCapacityTypingBudgetFromPlan(plan, limits)
	if err != nil || legacy.enabled || legacy.waiters != 0 || legacy.connections != 0 {
		t.Fatalf("legacy plan acquired typing: %+v %v", legacy, err)
	}
	plan["typing"] = map[string]any{"typingEnabled": "1", "maxWaiters": "2", "maxConnections": "3"}
	budget, err := relayCapacityTypingBudgetFromPlan(plan, limits)
	if err != nil || !budget.enabled || budget.waiters != 2 || budget.connections != 3 {
		t.Fatalf("qualified typing budget rejected: %+v %v", budget, err)
	}
	policy := capacityApplicationPolicy()
	proof := &relayCapacityProofContent{record: policy, limits: policy["limits"].(map[string]any), typing: &budget}
	snapshot, err := relayCapacitySnapshotFromQualifiedProof(proof)
	if err != nil || !snapshot.typingEnabled || snapshot.maxTypingWaiters != 2 || snapshot.maxTypingConnections != 3 {
		t.Fatalf("qualified proof lost typing budget: %+v %v", snapshot, err)
	}
	plan["typing"] = map[string]any{"typingEnabled": "1", "maxWaiters": "2", "maxConnections": "2"}
	if _, err := relayCapacityTypingBudgetFromPlan(plan, limits); err == nil {
		t.Fatal("accepted typing budget with no short request capacity")
	}
}

func TestRelayCapacitySnapshotNarrowsExistingSafetyPolicy(t *testing.T) {
	snapshot, err := relayCapacitySnapshotFromPolicy(capacityApplicationPolicy())
	if err != nil {
		t.Fatal(err)
	}
	base := relaypolicy.Capacity{TotalProfiles: 100, ReservedMembers: 10}
	admission, err := snapshot.admissionCapacity(base)
	if err != nil || admission.TotalProfiles != 50 || admission.ReservedMembers != 10 || base.TotalProfiles != 100 {
		t.Fatalf("profile overlay: %+v, %v", admission, err)
	}
	if _, err := snapshot.admissionCapacity(relaypolicy.Capacity{TotalProfiles: 100, ReservedMembers: 51}); err == nil {
		t.Fatal("reserved member quota larger than configured total accepted")
	}
	membersOnly, err := snapshot.admissionCapacity(relaypolicy.Capacity{TotalProfiles: 100, ReservedMembers: 100})
	if err != nil || membersOnly.TotalProfiles != 50 || membersOnly.ReservedMembers != 50 {
		t.Fatalf("member-only capacity reduction changed admission mode: %+v, %v", membersOnly, err)
	}
	sessions := relaySessionLimits{MaxActive: 64, MaxPending: 40}
	narrowed, err := snapshot.activeSessionLimit(sessions)
	if err != nil || narrowed.MaxActive != 25 || narrowed.MaxPending != 25 || sessions.MaxActive != 64 {
		t.Fatalf("connection overlay: %+v, %v", narrowed, err)
	}
	if !snapshot.allowsConnection(20, 4) || snapshot.allowsConnection(20, 5) ||
		snapshot.allowsConnection(25, 0) || snapshot.allowsConnection(-1, 0) {
		t.Fatal("combined active and pending session budget failed")
	}
	if ttl, err := snapshot.retentionForNewMessage(30 * 24 * time.Hour); err != nil || ttl != 14*24*time.Hour {
		t.Fatalf("new message TTL: %s, %v", ttl, err)
	}
}

func TestRelayCapacitySnapshotBlocksNewReservationsAboveLimit(t *testing.T) {
	snapshot, err := relayCapacitySnapshotFromPolicy(capacityApplicationPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if !snapshot.allowsQueuedBytes(127999999, 1) || snapshot.allowsQueuedBytes(128000000, 1) ||
		snapshot.allowsQueuedBytes(130000000, 1) || snapshot.allowsQueuedBytes(-1, 1) ||
		snapshot.allowsQueuedBytes(0, math.MaxInt64) {
		t.Fatal("queue reservation arithmetic failed")
	}
	if !snapshot.allowsAttachmentBytes(1999999999, 1) || snapshot.allowsAttachmentBytes(2000000000, 1) ||
		snapshot.allowsAttachmentBytes(8000000000, 1) {
		t.Fatal("attachment reservation arithmetic failed")
	}
}

func TestQualifiedCapacityCopiesPolicyWithoutChangingCaller(t *testing.T) {
	snapshot, err := relayCapacitySnapshotFromPolicy(capacityApplicationPolicy())
	if err != nil {
		t.Fatal(err)
	}
	snapshot.maxProfiles, snapshot.maxConnections, snapshot.messageTTL = 3, 2, time.Hour
	base := standaloneRelayPolicy{
		sessions: relaySessionLimits{MaxActive: 8, MaxPending: 8}, maxTTL: 2 * time.Hour,
		operatorAccess: &relaypolicy.AdmissionPolicy{Capacity: relaypolicy.Capacity{TotalProfiles: 10}},
	}
	qualified, err := base.withQualifiedCapacity(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.maxProfiles, snapshot.maxConnections, snapshot.messageTTL = 99, 99, 3*time.Hour
	if qualified.qualifiedCapacity.maxProfiles != 3 || qualified.sessions.MaxActive != 2 ||
		qualified.operatorAccess.Capacity.TotalProfiles != 3 || qualified.maxTTL != time.Hour ||
		base.operatorAccess.Capacity.TotalProfiles != 10 || base.qualifiedCapacity != nil {
		t.Fatalf("qualified policy changed with caller or base: %+v / %+v", qualified, base)
	}
	base.volatileBroker = true
	if _, err := base.withQualifiedCapacity(snapshot); err == nil {
		t.Fatal("temporary room accepted persistent Host capacity overlay")
	}
}
