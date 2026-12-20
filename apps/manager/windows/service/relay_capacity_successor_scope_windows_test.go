//go:build windows

package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestWindowsRelayCapacitySuccessorScopeRecords(t *testing.T) {
	h := func(ch string) string { return strings.Repeat(ch, 64) }
	runtime, session := h("1"), h("2")
	f := windowsRelaySchemaObservation{state: "POPULATED", revision: "8", operation: h("3"), digest: h("4")}
	epoch := map[string]string{"serverPID": "42", "serverCreatedFiletime": "0123456789abcdef",
		"serverServiceSID": "S-1-5-80-1234", "serverImageSHA256": h("5")}
	retireIntent := map[string]any{"phase": "RETIRE_INTENT", "recordDigest": h("6")}
	retired := map[string]any{"phase": "RETIRED", "recordDigest": h("7"),
		"previousRecordDigest": h("6"), "serverPID": "41", "serverCreatedFiletime": "0123456789abcdee"}
	intent := map[string]any{"phase": "RESTART_F_INTENT", "recordDigest": h("8"),
		"previousRecordDigest": h("7"), "restartRuntimeInstanceID": runtime,
		"restartSessionNonce": session, "restartSourceFRevision": "7",
		"restartSourceFOperation": h("9"), "restartSourceFHead": h("a"),
		"renewOperationID": f.operation}
	closed := map[string]any{"phase": "RESTART_CLOSED", "recordDigest": h("b"),
		"previousRecordDigest": h("8"), "restartIntentDigest": h("8"),
		"restartRuntimeInstanceID": runtime, "restartSessionNonce": session,
		"restartFRevision": f.revision, "restartFOperation": f.operation,
		"restartFHead": f.digest}
	for _, record := range []map[string]any{intent, closed} {
		record["restartServerPID"] = epoch["serverPID"]
		record["restartServerCreatedFiletime"] = epoch["serverCreatedFiletime"]
		record["restartServerServiceSID"] = epoch["serverServiceSID"]
		record["restartServerImageSHA256"] = epoch["serverImageSHA256"]
	}
	records := []map[string]any{{}, {}, {}, {}, {}, retireIntent, retired, intent, closed}
	check := func(want bool) {
		t.Helper()
		got, ok := windowsRelayCapacitySuccessorScopeRecords(records, runtime, session, epoch, f)
		if ok != want || ok && !reflect.DeepEqual(got, closed) {
			t.Fatalf("scope got ok=%t want=%t", ok, want)
		}
	}
	check(true)
	closed["restartServerPID"] = "43"
	check(false)
	closed["restartServerPID"] = epoch["serverPID"]
	closed["restartFHead"] = h("c")
	check(false)
	closed["restartFHead"] = f.digest
	records = append(records, map[string]any{"phase": "DRAIN_INTENT", "command": map[string]any{
		"runtimeInstanceID": runtime, "hostAuthorityHead": f.digest}})
	check(true)
	records[len(records)-1]["command"].(map[string]any)["hostAuthorityHead"] = h("c")
	check(false)
	records[len(records)-1]["command"].(map[string]any)["hostAuthorityHead"] = f.digest
	records[len(records)-1]["phase"] = "RETIRE_INTENT"
	check(false)
}

func TestWindowsRelayCapacityRestartClosedPollIsIdle(t *testing.T) {
	runtime := strings.Repeat("1", 64)
	fHead := strings.Repeat("2", 64)
	records := []map[string]any{{"phase": "RESTART_CLOSED", "restartRuntimeInstanceID": runtime,
		"restartFHead": fHead, "command": map[string]any{
			"runtimeInstanceID": strings.Repeat("3", 64), "relayID": strings.Repeat("4", 64),
			"relayGeneration": strings.Repeat("5", 64), "hostAuthorityHead": strings.Repeat("6", 64)}}}
	current := func(command map[string]any) bool {
		return windowsRelayCapacityRecordString(command, "hostAuthorityHead") == fHead &&
			windowsRelayCapacityRecordString(command, "relayID") == strings.Repeat("4", 64)
	}
	phase, command, digest, err := windowsRelayCapacityPollCommand(records, runtime, current, nil)
	if err != nil || phase != "IDLE" || command != nil || digest != windowsRelayCapacityZeroDigest {
		t.Fatalf("restart closed poll = %s, %v, %s, %v", phase, command, digest, err)
	}
	if _, _, _, err := windowsRelayCapacityPollCommand(records, strings.Repeat("7", 64), current, nil); err == nil {
		t.Fatal("foreign runtime accepted")
	}
	if _, _, _, err := windowsRelayCapacityPollCommand(records, runtime,
		func(map[string]any) bool { return false }, nil); err == nil {
		t.Fatal("stale Host F accepted")
	}
}
