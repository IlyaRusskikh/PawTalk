//go:build linux

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"pawtalk/server/internal/relaypolicy"
)

func TestRelayCapacityLaunchPlanExactBindingAndFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership fixture requires root; unowned denial is checked separately")
	}
	mount := filepath.Join(t.TempDir(), "capacity")
	if err := os.Mkdir(mount, 0750); err != nil {
		t.Fatal(err)
	}
	if err := unix.Chown(mount, 0, 65532); err != nil {
		t.Fatal(err)
	}
	plan, limits := testRelayCapacityOperatorPlan()
	relay, generation, runtime, session := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 64)
	stream, err := relaypolicy.DeviceMailboxBrokerStreamID(relaypolicy.FriendCodeScope{RelayID: relay, GenerationID: generation})
	if err != nil {
		t.Fatal(err)
	}
	budgets := map[string]any{"state": "PINNED", "device": map[string]any{"streamID": stream, "maxRecords": "1", "maxBytes": "4096", "payloadOverheadBytes": "1", "markerBytes": "1"}, "firstContact": map[string]any{"maxEnvelopeBytes": "1024", "maxReservedBytes": "2048", "maxReservations": "1", "maxRetainedReservations": "1", "resolutions": "1"}}
	budgetRaw, _ := json.Marshal(budgets)
	plan["brokerBudgetDigest"] = relayCapacityDigest("pawtalk/relay-capacity/broker-budget/v1", budgetRaw)
	record := map[string]any{"schemaVersion": "2", "binding": map[string]any{"relayID": relay, "relayGeneration": generation, "runtimeInstanceID": runtime, "sessionNonce": session}, "limits": limits, "operatorPlan": plan, "brokerBudgets": budgets}
	raw, _ := json.Marshal(record)
	path := filepath.Join(mount, "plan.json")
	if err := os.WriteFile(path, raw, 0640); err != nil {
		t.Fatal(err)
	}
	if err := unix.Chown(path, 0, 65532); err != nil {
		t.Fatal(err)
	}
	if _, err := readRelayCapacityLaunchPlan(mount, relay, generation, runtime, session); err != nil {
		t.Fatalf("valid plan rejected: %v", err)
	}
	if _, err := readRelayCapacityLaunchPlan(mount, relay, generation, runtime, strings.Repeat("e", 64)); err == nil {
		t.Fatal("foreign session accepted")
	}
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := readRelayCapacityLaunchPlan(mount, relay, generation, runtime, session); err == nil {
		t.Fatal("writable plan accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(mount, "foreign"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := readRelayCapacityLaunchPlan(mount, relay, generation, runtime, session); err == nil {
		t.Fatal("symlink plan accepted")
	}
}

func TestRelayCapacityLaunchPlanRejectsUnownedMount(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can create the owned positive fixture")
	}
	mount := filepath.Join(t.TempDir(), "capacity")
	if err := os.Mkdir(mount, 0750); err != nil {
		t.Fatal(err)
	}
	if _, err := readRelayCapacityLaunchPlan(mount, strings.Repeat("a", 64), strings.Repeat("b", 64),
		strings.Repeat("c", 64), strings.Repeat("d", 64)); err == nil {
		t.Fatal("unowned launch mount accepted")
	}
}
