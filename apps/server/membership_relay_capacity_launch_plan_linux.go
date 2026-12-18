//go:build linux

package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// readRelayCapacityLaunchPlan reads only the exact Host-owned, process-bound
// prelaunch choice. It is an input to closed bootstrap, never OPEN authority.
func readRelayCapacityLaunchPlan(mount, relayID, generation, runtime, session string) (*relayCapacityLaunchPlan, error) {
	if !filepath.IsAbs(mount) || filepath.Clean(mount) != mount ||
		!relayCapacityHex(relayID, false) || !relayCapacityHex(generation, false) ||
		!relayCapacityHex(runtime, false) || !relayCapacityHex(session, false) {
		return nil, errRelayCapacityNeutral
	}
	fd, err := unix.Open(mount, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errRelayCapacityNeutral
	}
	defer unix.Close(fd)
	var directory unix.Stat_t
	if unix.Fstat(fd, &directory) != nil || directory.Mode&unix.S_IFMT != unix.S_IFDIR ||
		directory.Uid != 0 || directory.Gid != 65532 || directory.Mode&0777 != 0750 {
		return nil, errRelayCapacityNeutral
	}
	planFD, err := unix.Openat(fd, "plan.json", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errRelayCapacityNeutral
	}
	file := os.NewFile(uintptr(planFD), "plan.json")
	defer file.Close()
	var info unix.Stat_t
	if unix.Fstat(planFD, &info) != nil || info.Mode&unix.S_IFMT != unix.S_IFREG ||
		info.Uid != 0 || info.Gid != 65532 || info.Mode&0777 != 0640 || info.Nlink != 1 ||
		info.Size < 1 || info.Size > relayCapacityNeutralFrameLimit {
		return nil, errRelayCapacityNeutral
	}
	raw, err := io.ReadAll(io.LimitReader(file, relayCapacityNeutralFrameLimit+1))
	if err != nil || len(raw) != int(info.Size) {
		return nil, errRelayCapacityNeutral
	}
	record, err := decodeRelayCapacityRecord(raw)
	if err != nil || !relayCapacityFields(record, []string{"schemaVersion", "binding", "limits", "operatorPlan", "brokerBudgets"}) ||
		relayCapacityString(record, "schemaVersion") != "2" {
		return nil, errRelayCapacityNeutral
	}
	binding, ok := record["binding"].(map[string]any)
	if !ok || !relayCapacityFields(binding, []string{"relayID", "relayGeneration", "runtimeInstanceID", "sessionNonce"}) ||
		relayCapacityString(binding, "relayID") != relayID ||
		relayCapacityString(binding, "relayGeneration") != generation ||
		relayCapacityString(binding, "runtimeInstanceID") != runtime ||
		relayCapacityString(binding, "sessionNonce") != session {
		return nil, errRelayCapacityNeutral
	}
	limits, ok := record["limits"].(map[string]any)
	if !ok {
		return nil, errRelayCapacityNeutral
	}
	plan, ok := record["operatorPlan"].(map[string]any)
	if !ok || validateRelayCapacityOperatorPlan(plan, limits) != nil {
		return nil, errRelayCapacityNeutral
	}
	budgets, ok := record["brokerBudgets"].(map[string]any)
	if !ok || relayCapacityString(budgets, "state") != "PINNED" {
		return nil, errRelayCapacityNeutral
	}
	budgetRaw, err := json.Marshal(budgets)
	if err != nil || relayCapacityString(plan, "brokerBudgetDigest") !=
		relayCapacityDigest("pawtalk/relay-capacity/broker-budget/v1", budgetRaw) {
		return nil, errRelayCapacityNeutral
	}
	if !relayCapacityFields(budgets, []string{"state", "device", "firstContact"}) {
		return nil, errRelayCapacityNeutral
	}
	device, ok := budgets["device"].(map[string]any)
	if !ok || !relayCapacityFields(device, []string{"streamID", "maxRecords", "maxBytes", "payloadOverheadBytes", "markerBytes"}) ||
		!relayCapacityHex(strings.TrimPrefix(relayCapacityString(device, "streamID"), "PAWTALK_MAILBOX_"), false) ||
		!strings.HasPrefix(relayCapacityString(device, "streamID"), "PAWTALK_MAILBOX_") {
		return nil, errRelayCapacityNeutral
	}
	for _, field := range []string{"maxRecords", "maxBytes", "payloadOverheadBytes", "markerBytes"} {
		if !relayCapacityDecimal(relayCapacityString(device, field), true) {
			return nil, errRelayCapacityNeutral
		}
	}
	first, ok := budgets["firstContact"].(map[string]any)
	if !ok || !relayCapacityFields(first, []string{"maxEnvelopeBytes", "maxReservedBytes", "maxReservations", "maxRetainedReservations", "resolutions"}) {
		return nil, errRelayCapacityNeutral
	}
	friend := plan["friendRequest"].(map[string]any)
	for _, field := range []string{"maxEnvelopeBytes", "maxReservedBytes", "maxReservations", "maxRetainedReservations", "resolutions"} {
		if relayCapacityString(first, field) != relayCapacityString(friend, field) {
			return nil, errRelayCapacityNeutral
		}
	}
	return &relayCapacityLaunchPlan{limits: limits, plan: plan, brokerBudgets: budgets, runtime: runtime, session: session}, nil
}
