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
