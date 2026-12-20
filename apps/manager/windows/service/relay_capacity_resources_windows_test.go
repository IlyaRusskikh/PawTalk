//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWindowsRelayResourcesWireBindsFullPlanAndExactMAC(t *testing.T) {
	var secret [32]byte
	secret[0] = 7
	plan := map[string]any{"schemaVersion": "2", "binding": map[string]any{
		"relayID": strings.Repeat("a", 64), "relayGeneration": strings.Repeat("b", 64),
		"runtimeInstanceID": strings.Repeat("c", 64), "sessionNonce": strings.Repeat("d", 64)},
		"limits":        map[string]any{"maxQueuedBytes": "5"},
		"operatorPlan":  map[string]any{"checkpoint": "selected"},
		"brokerBudgets": map[string]any{"state": "PINNED"}}
	digest, err := windowsRelayResourcesPlanDigest(plan)
	if err != nil || !windowsRelayCapacityRecordHex(digest, false) {
		t.Fatal(err)
	}
	plan["brokerBudgets"].(map[string]any)["state"] = "FOREIGN"
	changed, err := windowsRelayResourcesPlanDigest(plan)
	if err != nil || changed == digest {
		t.Fatal("broker budget mutation preserved plan digest")
	}
	request := windowsRelayResourcesRequest{Operation: "capacity-resources", Nonce: strings.Repeat("1", 64),
		RuntimeInstanceID: strings.Repeat("c", 64), SessionNonce: strings.Repeat("d", 64), PlanDigest: digest}
	raw, err := windowsRelayResourcesSign(request, secret, windowsRelayResourcesRequestDomain)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := windowsRelayResourcesVerify(raw, secret, windowsRelayResourcesRequestDomain, 6); !ok {
		t.Fatal("exact request MAC rejected")
	}
	if _, ok := windowsRelayResourcesVerify(raw, secret, windowsRelayResourcesClaimDomain, 6); ok {
		t.Fatal("request MAC crossed claim domain")
	}
	var object map[string]any
	if json.Unmarshal(raw, &object) != nil {
		t.Fatal("request JSON rejected")
	}
	object["planDigest"] = changed
	altered, _ := json.Marshal(object)
	if _, ok := windowsRelayResourcesVerify(altered, secret, windowsRelayResourcesRequestDomain, 6); ok {
		t.Fatal("changed plan accepted with old MAC")
	}
	if _, ok := windowsRelayResourcesVerify(append([]byte(" "), raw...), secret,
		windowsRelayResourcesRequestDomain, 6); ok {
		t.Fatal("noncanonical wire accepted")
	}
}

func TestWindowsRelayResourcesIntentIsOneUseAndClaimExact(t *testing.T) {
	lease, _, _, _, owner := testWindowsRelayCapacityCommittedSchema(t)
	runtime := strings.Repeat("e", 64)
	request := windowsRelayResourcesRequest{Operation: "capacity-resources", Nonce: strings.Repeat("1", 64),
		RuntimeInstanceID: runtime, SessionNonce: strings.Repeat("2", 64), PlanDigest: strings.Repeat("3", 64)}
	binding := windowsRelayWorkerBinding{Project: "pawtalk-123456789abc", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("d", 32)}
	f := windowsRelaySchemaObservation{state: "EMPTY", revision: "1",
		operation: strings.Repeat("7", 64), digest: strings.Repeat("8", 64)}
	if err := writeWindowsRelayResourcesIntent(lease, owner, request, binding,
		strings.Repeat("4", 64), f, 1234); err != nil {
		t.Fatal(err)
	}
	if err := writeWindowsRelayResourcesIntent(lease, owner, request, binding,
		strings.Repeat("4", 64), f, 1234); err == nil {
		t.Fatal("second offer wrote over one-use intent")
	}
	root, path, ok := windowsRelayResourcesIntentPath(lease.control, runtime)
	if !ok || filepath.Dir(path) != root {
		t.Fatal("intent left protected root")
	}
	if _, err := windowsRelayCapacityReadProtected(path, owner, 2048); err != nil {
		t.Fatal(err)
	}
	if origin, ok := windowsRelayResourcesOriginF(lease, owner, runtime); !ok || origin != f {
		t.Fatal("protected resource origin F was not recovered exactly")
	}
	digest := strings.Repeat("5", 64)
	if err := writeWindowsRelayResourcesClaim(lease, owner, runtime, digest); err != nil {
		t.Fatal(err)
	}
	if !windowsRelayResourcesClaimedForProcess(lease, owner, runtime, binding,
		strings.Repeat("4", 64), request.SessionNonce, request.PlanDigest, f, 1234) {
		t.Fatal("exact protected claim not recognized")
	}
	if windowsRelayResourcesClaimedForProcess(lease, owner, runtime, binding,
		strings.Repeat("4", 64), request.SessionNonce, request.PlanDigest, f, 1235) ||
		windowsRelayResourcesClaimedForProcess(lease, owner, runtime, binding,
			strings.Repeat("4", 64), request.SessionNonce, strings.Repeat("6", 64), f, 1234) ||
		windowsRelayResourcesClaimedForProcess(lease, owner, runtime, binding,
			strings.Repeat("4", 64), request.SessionNonce, request.PlanDigest,
			windowsRelaySchemaObservation{state: "EMPTY", revision: "2", operation: f.operation, digest: f.digest}, 1234) {
		t.Fatal("foreign process or plan reused protected claim")
	}
	if err := writeWindowsRelayResourcesClaim(lease, owner, runtime, digest); err != nil {
		t.Fatalf("exact claim retry rejected: %v", err)
	}
	if err := writeWindowsRelayResourcesClaim(lease, owner, runtime, strings.Repeat("6", 64)); err == nil {
		t.Fatal("foreign offer digest accepted")
	}
	if _, err := os.Stat(path + ".claimed"); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsRelayFirstPolicyRequiresBothBootstrapFTransitions(t *testing.T) {
	schema := windowsRelaySchemaObservation{state: "ABSENT", revision: "4",
		operation: strings.Repeat("1", 64), digest: strings.Repeat("2", 64)}
	resource := schema
	resource.state = "EMPTY"
	current := windowsRelaySchemaObservation{state: "PINNED", revision: "6",
		operation: strings.Repeat("3", 64), digest: strings.Repeat("4", 64)}
	if !windowsRelayFirstPolicyFProgression(schema, resource, current) {
		t.Fatal("schema, protected resource and two bootstrap F transitions rejected")
	}
	for _, revision := range []string{"4", "5", "7"} {
		foreign := current
		foreign.revision = revision
		if windowsRelayFirstPolicyFProgression(schema, resource, foreign) {
			t.Fatalf("wrong bootstrap F revision accepted: %s", revision)
		}
	}
	foreign := resource
	foreign.digest = strings.Repeat("5", 64)
	if windowsRelayFirstPolicyFProgression(schema, foreign, current) {
		t.Fatal("resource F outside confirmed schema epoch accepted")
	}
}

func TestWindowsRelayResourcesCheckpointLimitsAtSelection(t *testing.T) {
	selected := map[string]any{"limits": map[string]any{"maxAttachmentBytes": "2000000000"},
		"operatorPlan": map[string]any{"checkpoint": map[string]any{
			"maxAttachments": "25", "maxBrokerBytes": "128000000"}}}
	limits, err := windowsRelayResourcesCheckpointLimits(selected)
	if err != nil || !limits.valid() || limits.TotalLimit != 2128000000 {
		t.Fatalf("valid selected limits rejected: %+v %v", limits, err)
	}
	selected["operatorPlan"].(map[string]any)["checkpoint"].(map[string]any)["maxAttachments"] = "4097"
	if _, err := windowsRelayResourcesCheckpointLimits(selected); err == nil {
		t.Fatal("unsupported checkpoint attachments accepted")
	}
	selected["operatorPlan"].(map[string]any)["checkpoint"].(map[string]any)["maxAttachments"] = "25"
	selected["limits"].(map[string]any)["maxAttachmentBytes"] = "68719476736"
	if _, err := windowsRelayResourcesCheckpointLimits(selected); err == nil {
		t.Fatal("unsupported total checkpoint bytes accepted")
	}
}

func TestWindowsRelayResourcesFreshScopedDirectoryRequalifiesOnNTFS(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !user.User.Sid.IsValid() {
		t.Fatal(err)
	}
	parent := t.TempDir()
	parentHandle, err := windows.CreateFile(wide(parent), windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(err)
	}
	parent, _ = windowsRelayFinalLaunchPath(parentHandle, parent, true)
	_ = windows.CloseHandle(parentHandle)
	path := filepath.Join(parent, "relay-payload-"+strings.Repeat("a", 64)+"-"+strings.Repeat("b", 64))
	security, err := windowsRelayCheckpointDirectorySecurity(user.User.Sid, nil)
	if err != nil {
		t.Fatal(err)
	}
	attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: security}
	if err := windows.CreateDirectory(wide(path), &attributes); err != nil {
		t.Fatal(err)
	}
	bootstrap, err := windows.SecurityDescriptorFromString("O:" + user.User.Sid.String() + "D:P(A;;GA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(wide(path), windowsRelayPayloadAccess,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, exact := windowsRelayFinalLaunchPath(handle, path, true)
	acl := windowsRelayLaunchPayloadMatches(handle, bootstrap, nil)
	if !exact || !acl {
		_ = windows.CloseHandle(handle)
		t.Fatalf("fresh scoped directory did not pass exact path, ACL and NTFS checks: exact=%v acl=%v path=%s", exact, acl, path)
	}
	_ = windows.CloseHandle(handle)
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	// The flushed protected intent is tested separately. This test does not
	// claim survival of an OS crash or power loss for this directory entry.
}

func TestWindowsRelayResourcesPinnedBudgetObservationRetainsEmptySnapshot(t *testing.T) {
	relay, generation := strings.Repeat("a", 64), strings.Repeat("b", 64)
	stream := sha256.Sum256([]byte("pawtalk-mailbox-stream\x00" + relay + "\x00" + generation))
	budgets := map[string]any{"state": "PINNED", "device": map[string]any{
		"streamID":   "PAWTALK_MAILBOX_" + hex.EncodeToString(stream[:]),
		"maxRecords": "1000", "maxBytes": "123846400", "payloadOverheadBytes": "512", "markerBytes": "512"},
		"firstContact": map[string]any{"maxEnvelopeBytes": "4096", "maxReservedBytes": "4000000",
			"maxReservations": "100", "maxRetainedReservations": "100", "resolutions": "1"}}
	observation, err := json.Marshal(map[string]any{"wireVersion": "3", "schema": "EMPTY",
		"f": map[string]any{"revision": "1", "operation": strings.Repeat("c", 64),
			"digest": strings.Repeat("d", 64)}, "s": nil, "c": nil, "brokerBudgets": budgets})
	if err != nil {
		t.Fatal(err)
	}
	f, ok := windowsRelaySchemaObservationFromRaw(observation)
	if !ok || f.state != "EMPTY" || f.revision != "1" || f.digest != strings.Repeat("d", 64) {
		t.Fatal("signed v3 EMPTY broker budget observation discarded")
	}
	budgets["state"] = "UNPINNED"
	invalid, _ := json.Marshal(map[string]any{"wireVersion": "3", "schema": "EMPTY",
		"f": map[string]any{"revision": "1", "operation": strings.Repeat("c", 64),
			"digest": strings.Repeat("d", 64)}, "s": nil, "c": nil, "brokerBudgets": budgets})
	if _, ok := windowsRelaySchemaObservationFromRaw(invalid); ok {
		t.Fatal("unqualified broker budgets retained as EMPTY proof")
	}
}

func TestWindowsRelayResourcesOfferRequiresSignedV2EmptySequence(t *testing.T) {
	session := &windowsRelayCommunityAuthoritySession{capacitySequence: 1,
		capacityObserved: []byte(`{"wireVersion":"2","schema":"EMPTY"}`)}
	snapshot := &windowsRelayCapacitySignedSnapshot{sequence: 1,
		f: windowsRelaySchemaObservation{state: "EMPTY"}}
	if !windowsRelayResourcesCurrentV2Empty(session, snapshot) {
		t.Fatal("current v2 EMPTY evidence rejected")
	}
	session.capacityObserved = []byte(`{"wireVersion":"3","schema":"EMPTY"}`)
	if windowsRelayResourcesCurrentV2Empty(session, snapshot) {
		t.Fatal("v3 budget observation used to create a first resource offer")
	}
	session.capacityObserved = []byte(`{"wireVersion":"2","schema":"EMPTY"}`)
	session.capacitySequence = 2
	if windowsRelayResourcesCurrentV2Empty(session, snapshot) {
		t.Fatal("old observation sequence reused")
	}
}

func TestWindowsRelayResourcesClaimWriteFailurePreservesExactRetry(t *testing.T) {
	offer := &windowsRelayScopedResourceOffer{checkpoint: &windowsRelayCheckpointLaunch{peer: windows.Handle(123)}}
	closed := 0
	closePeer := func(handle windows.Handle) error {
		if handle != 123 {
			t.Fatal("foreign pipe peer closed")
		}
		closed++
		return nil
	}
	if err := windowsRelayResourcesFinalizeClaim(offer, func() error { return errors.New("transient write error") },
		closePeer); err == nil || offer.claimed || offer.checkpoint.peer != 123 || closed != 0 {
		t.Fatal("failed durable claim consumed the pipe peer")
	}
	if err := windowsRelayResourcesFinalizeClaim(offer, func() error { return nil }, closePeer); err != nil ||
		!offer.claimed || offer.checkpoint.peer != 0 || closed != 1 {
		t.Fatal("exact retry failed to claim")
	}
	if err := windowsRelayResourcesFinalizeClaim(offer, func() error { return nil }, closePeer); err != nil || closed != 1 {
		t.Fatal("idempotent claim closed pipe twice")
	}
}
