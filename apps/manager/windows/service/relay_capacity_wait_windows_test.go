//go:build windows

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testWindowsRelayCapacityWaitSession(t *testing.T, project string) *windowsRelayCommunityAuthoritySession {
	t.Helper()
	session, err := newWindowsRelayCommunityAuthoritySession(strings.Repeat("e", 64),
		windowsRelayWorkerBinding{Project: project, RelayID: strings.Repeat("a", 64),
			Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("d", 32)}, "",
		func(context.Context, []byte, func() bool) ([]byte, error) {
			return nil, errWindowsRelayCommunityCommandsUnavailable
		})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.handle(t.Context(), []byte(`{"operation":"bootstrap","runtimeInstanceID":"`+session.runtimeID+`"}`),
		func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(session.clear)
	return session
}

func TestWindowsRelayLegacyIdleWaitFinishesWithinPipeMargin(t *testing.T) {
	session := testWindowsRelayCapacityWaitSession(t, "pawtalk-123456789abc")
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	reply, err := session.waitWindowsRelayLegacyCapacity(ctx,
		[]byte(`{"operation":"capacity-wait"}`), func() bool { return true },
		func() (windowsRelayCapacityReadyIntent, bool) { return windowsRelayCapacityReadyIntent{}, false })
	if err != nil || string(reply) != `{"operation":"capacity-idle"}` {
		t.Fatalf("legacy idle response missed its transport margin: %q, %v", reply, err)
	}
}

func TestWindowsRelayNativeHostKeepsPinnedPipeDuringReboundWrite(t *testing.T) {
	session := testWindowsRelayCapacityWaitSession(t, "pawtalk-123456789abc")
	session.schemaInFlight = true
	readyCalls := 0
	reply, err := session.waitWindowsRelayCapacity(t.Context(), []byte(`{"operation":"capacity-wait"}`),
		func() bool { return true }, func() (windowsRelayCapacityReadyIntent, bool) {
			readyCalls++
			return windowsRelayCapacityReadyIntent{}, false
		})
	if err != nil || string(reply) != `{"operation":"capacity-busy"}` || readyCalls != 0 {
		t.Fatalf("native wait did not hold the pinned pipe: %q, %v, ready=%d", reply, err, readyCalls)
	}
	reply, err = session.handle(t.Context(), []byte(`{"operation":"capacity-challenge"}`),
		func() bool { return true })
	if err != nil || string(reply) != `{"operation":"capacity-busy"}` {
		t.Fatalf("native observation did not hold the pinned pipe: %q, %v", reply, err)
	}
	reply, err = session.nativeDenyPolicyCapability(t.Context(),
		[]byte(`{"operation":"deny-policy-capabilities"}`), func() bool { return true }, "")
	if err != nil || string(reply) != `{"operation":"capacity-busy"}` {
		t.Fatalf("native deny refresh did not hold the pinned pipe: %q, %v", reply, err)
	}
}

func TestWindowsRelayNativeWaitOnlyExactVirginRebound(t *testing.T) {
	control, owner, lease, identity, journal := testWindowsRelayCapacityFirstSchema(t)
	root := filepath.Dir(filepath.Dir(filepath.Dir(control)))
	session := testWindowsRelayCapacityWaitSession(t, identity.record.Project)
	request := []byte(`{"operation":"capacity-wait"}`)
	call := func(artifact string) ([]byte, error) {
		return handleWindowsRelayNativeCommunityCall(t.Context(), session, request, func() bool { return true },
			root, owner, artifact)
	}
	reply, err := call(testWindowsRelayCapacityServerArtifact)
	if err != nil {
		t.Fatal(err)
	}
	var ready windowsRelayCapacityWaitResponse
	if json.Unmarshal(reply, &ready) != nil || ready.Operation != "capacity-ready" ||
		ready.Phase != "RUNTIME_REBOUND" || ready.OperationID != strings.Repeat("c", 64) ||
		ready.RuntimeInstanceID != session.runtimeID {
		t.Fatalf("native wait did not bind exact rebound: %s", reply)
	}
	mac, err := windowsRelayHostFrameMAC(session.secret, windowsRelayCapacityWaitResponseDomain,
		[]string{ready.Phase, ready.IntentDigest, ready.OperationID, ready.RuntimeInstanceID})
	if err != nil || ready.MAC != hex.EncodeToString(mac) {
		t.Fatal("ready response MAC missing exact operation")
	}
	if _, ok := windowsRelayCapacityReboundReady(root, owner, session.binding, session.runtimeID,
		strings.Repeat("9", 64)); ok {
		t.Fatal("foreign artifact advertised as ready")
	}
	if _, ok := windowsRelayCapacityReboundReady(root, owner, session.binding, strings.Repeat("9", 64),
		testWindowsRelayCapacityServerArtifact); ok {
		t.Fatal("foreign runtime advertised as ready")
	}
	if _, ok := windowsRelayCapacityReboundReady(root, owner, session.binding, session.runtimeID,
		testWindowsRelayCapacityServerArtifact); !ok {
		t.Fatal("virgin rebound unavailable")
	}
	record := windowsRelayCapacitySchemaRecord{RelayID: session.binding.RelayID,
		Generation: session.binding.Generation, Operation: strings.Repeat("c", 64),
		Runtime: session.runtimeID, Session: strings.Repeat("1", 64), FRevision: "1",
		FOperation: strings.Repeat("f", 64), FDigest: strings.Repeat("0", 64)}
	allow := func(windowsRelayCapacitySchemaRecord) bool { return true }
	if err := journal.prepare(lease, record, allow, allow); err != nil {
		t.Fatal(err)
	}
	if _, ok := windowsRelayCapacityReboundReady(root, owner, session.binding, session.runtimeID,
		testWindowsRelayCapacityServerArtifact); ok {
		t.Fatal("prepared journal falsely advertised as fresh activation")
	}
	phase, prepared, err := journal.read()
	if err != nil || phase != "SCHEMA_PREPARED" || prepared == nil {
		t.Fatalf("prepared journal unavailable: %v", err)
	}
	if err := journal.confirm(lease, *prepared, allow, allow); err != nil {
		t.Fatal(err)
	}
	if _, _, phase, ok := readWindowsRelayCapacitySchemaScope(root, owner, session.binding,
		session.runtimeID, testWindowsRelayCapacityServerArtifact); !ok || phase != "SCHEMA_CONFIRMED" {
		t.Fatal("read-only status did not verify confirmed schema")
	}
	if _, _, _, ok := openWindowsRelayCapacitySchemaScope(root, owner, session.binding,
		session.runtimeID, testWindowsRelayCapacityServerArtifact); ok {
		t.Fatal("confirmed schema reopened the first activation lane")
	}
}

func TestWindowsRelayNativeWaitDoesNotAcceptLegacySession(t *testing.T) {
	_, _, _, identity, _ := testWindowsRelayCapacityFirstSchema(t)
	session := testWindowsRelayCapacityWaitSession(t, identity.record.Project)
	session.genesis = strings.Repeat("1", 64)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := session.waitWindowsRelayCapacity(ctx, []byte(`{"operation":"capacity-wait"}`),
		func() bool { return true }, func() (windowsRelayCapacityReadyIntent, bool) {
			return windowsRelayCapacityReadyIntent{strings.Repeat("1", 64), strings.Repeat("2", 64)}, true
		}); err == nil {
		t.Fatal("legacy genesis session received native wait")
	}
}

func TestWindowsRelayNativeSchemaDispatchStaysClosedWithoutInstalledLock(t *testing.T) {
	control, owner, _, identity, journal := testWindowsRelayCapacityFirstSchema(t)
	root := filepath.Dir(filepath.Dir(filepath.Dir(control)))
	session := testWindowsRelayCapacityWaitSession(t, identity.record.Project)
	request := []byte(`{"operation":"schema-challenge"}`)
	if _, err := handleWindowsRelayNativeCommunityCall(t.Context(), session, request,
		func() bool { return true }, root, owner, testWindowsRelayCapacityServerArtifact); err == nil {
		t.Fatal("challenge accepted before signed F+ABSENT observation")
	}
	testWindowsRelaySchemaObservation(t, session, "ABSENT")
	reply, err := handleWindowsRelayNativeCommunityCall(t.Context(), session, request,
		func() bool { return true }, root, owner, testWindowsRelayCapacityServerArtifact)
	if err != nil {
		t.Fatal(err)
	}
	var challenge windowsRelaySchemaChallenge
	if json.Unmarshal(reply, &challenge) != nil || challenge.State != "ABSENT" {
		t.Fatal("native dispatch did not issue ABSENT schema challenge")
	}
	prepare := testWindowsRelaySchemaRequest(t, session, challenge, "SCHEMA_PREPARE", windowsRelaySchemaZeroDigest)
	if _, err := handleWindowsRelayNativeCommunityCall(t.Context(), session, prepare,
		func() bool { return true }, root, owner, testWindowsRelayCapacityServerArtifact); err == nil {
		t.Fatal("first schema prepared without installed operation lock")
	}
	phase, _, err := journal.read()
	if err != nil || phase != "VIRGIN" {
		t.Fatal("failed dispatch spent schema virginity")
	}
}
