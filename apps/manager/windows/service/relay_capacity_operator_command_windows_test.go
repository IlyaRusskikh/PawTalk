//go:build windows

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"golang.org/x/sys/windows"
	"strings"
	"testing"
	"time"
)

func testWindowsRelayCapacityOperatorCommand() string {
	raw, _ := json.Marshal(windowsRelayCapacityOperatorCommand{Action: "prepare-native",
		Project: "pawtalk-123456789abc", RelayID: strings.Repeat("a", 64), Generation: strings.Repeat("b", 64)})
	return string(raw)
}

func TestWindowsRelayCapacityCurrentWitnessAcceptsOnlySameFreshSignedState(t *testing.T) {
	now := time.Now()
	f := windowsRelaySchemaObservation{state: "ABSENT", revision: "7", operation: strings.Repeat("a", 64), digest: strings.Repeat("b", 64)}
	original := &windowsRelayCapacitySignedSnapshot{sequence: 10, seenAt: now.Add(-time.Second), f: f}
	refreshed := &windowsRelayCapacitySignedSnapshot{sequence: 11, seenAt: now.Add(-100 * time.Millisecond), f: f}
	expected := windowsRelayFreshPinnedObservation{snapshot: original}
	if !windowsRelayCapacityCurrentWitnessMatches(expected, refreshed, nil, now) {
		t.Fatal("same fresh signed F was rejected after ordinary observation refresh")
	}
	changed := *refreshed
	changed.f.revision = "8"
	if windowsRelayCapacityCurrentWitnessMatches(expected, &changed, nil, now) ||
		windowsRelayCapacityCurrentWitnessMatches(expected, original, nil, now.Add(6*time.Second)) ||
		windowsRelayCapacityCurrentWitnessMatches(expected, nil, nil, now) {
		t.Fatal("changed, stale or absent signed F was accepted")
	}
	// A real v3 policy capability signs the F head, without its schema state.
	policyHead := windowsRelaySchemaObservation{revision: f.revision, operation: f.operation, digest: f.digest}
	policy := &windowsRelayCapacityPolicySnapshot{seenAt: now.Add(-500 * time.Millisecond), f: policyHead, policyDigest: strings.Repeat("c", 64)}
	expected.policy = policy
	updated := &windowsRelayCapacityPolicySnapshot{seenAt: now.Add(-200 * time.Millisecond), f: policyHead, policyDigest: policy.policyDigest}
	if !windowsRelayCapacityCurrentWitnessMatches(expected, refreshed, updated, now) {
		t.Fatal("same fresh signed policy was rejected after ordinary refresh")
	}
	updated.policyDigest = strings.Repeat("d", 64)
	if windowsRelayCapacityCurrentWitnessMatches(expected, refreshed, updated, now) ||
		windowsRelayCapacityCurrentWitnessMatches(expected, refreshed, nil, now) {
		t.Fatal("changed or absent policy proof was accepted")
	}
	updated.policyDigest = policy.policyDigest
	updated.f.operation = strings.Repeat("e", 64)
	if windowsRelayCapacityCurrentWitnessMatches(expected, refreshed, updated, now) {
		t.Fatal("policy proof for a foreign F operation was accepted")
	}
}

func TestWindowsRelayCapacityOperatorPipePinsResidentAndAction(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	name := windowsRelayRecoveryPipeName(root)
	descriptor, err := windows.SecurityDescriptorFromString("O:" + user.User.Sid.String() +
		"D:P(A;;0x00120183;;;" + user.User.Sid.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	pipe, err := createWindowsRelayRecoveryPipe(name, descriptor)
	if err != nil {
		t.Fatal(err)
	}
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, windows.GetCurrentProcessId())
	if err != nil {
		windows.CloseHandle(pipe)
		t.Fatal(err)
	}
	defer windows.CloseHandle(process)
	transport := &windowsRelayHostPipe{pipe: pipe, process: process}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	called := make(chan string, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer windows.CloseHandle(pipe)
		serveWindowsRelayLocalPipe(ctx, transport, func() {
			exchangeWindowsRelayRecoveryActions(ctx, transport, root,
				func() bool { return windowsRelayPipeClientIs(pipe, user.User.Sid) },
				func(context.Context, string) error { return errWindowsRelayCapacityOperatorCommand },
				func(context.Context) (string, error) { return "", errWindowsRelayCapacityOperatorCommand },
				func(context.Context, string) error { return errWindowsRelayCapacityOperatorCommand },
				func(context.Context, windowsRelayObservation) []byte { return nil },
				func(context.Context) []byte { return nil },
				func(context.Context, string) []byte { return nil },
				func(context.Context, string) []byte { return nil },
				func(context.Context, string) []byte { return nil },
				func(_ context.Context, command string) []byte {
					called <- command
					return []byte(`{"phase":"OPERATOR_REQUESTED"}`)
				}, func(context.Context, string) []byte { return []byte(`{"reason":"RELAY_CUTOVER_INCOMPLETE"}`) },
				func(_ context.Context, command string) []byte {
					called <- command
					return []byte(`{"phase":"RUNTIME_REBOUND","schemaPhase":"VIRGIN"}`)
				})
		})
	}()
	command := testWindowsRelayCapacityOperatorCommand()
	response, err := callWindowsRelayRecoveryAction(ctx, name, process, root, windowsRelayPrepareCapacity, command,
		func(handle windows.Handle) bool {
			var pid uint32
			return windows.GetNamedPipeServerProcessId(handle, &pid) == nil && pid == windows.GetCurrentProcessId()
		})
	if err != nil || response != `{"phase":"OPERATOR_REQUESTED"}` {
		t.Fatalf("operator pipe result: %q %v", response, err)
	}
	if received := <-called; received != command {
		t.Fatalf("operator scope changed: %q", received)
	}
	response, err = callWindowsRelayRecoveryAction(ctx, name, process, root, windowsRelayObserveCapacityCutover, "",
		func(handle windows.Handle) bool {
			var pid uint32
			return windows.GetNamedPipeServerProcessId(handle, &pid) == nil && pid == windows.GetCurrentProcessId()
		})
	if err != nil || response != `{"reason":"RELAY_CUTOVER_INCOMPLETE"}` {
		t.Fatalf("read-only cutover status drifted: %q %v", response, err)
	}
	continueCommand := testWindowsRelayCapacityContinueCommand()
	response, err = callWindowsRelayRecoveryAction(ctx, name, process, root, windowsRelayContinueCapacity,
		continueCommand, func(handle windows.Handle) bool {
			var pid uint32
			return windows.GetNamedPipeServerProcessId(handle, &pid) == nil && pid == windows.GetCurrentProcessId()
		})
	if err != nil || response != `{"phase":"RUNTIME_REBOUND","schemaPhase":"VIRGIN"}` || <-called != continueCommand {
		t.Fatalf("continuation pipe drifted: %q %v", response, err)
	}
	cancel()
	<-done
}

func TestWindowsRelayCapacityOperatorCommandExactScope(t *testing.T) {
	valid := testWindowsRelayCapacityOperatorCommand()
	if _, ok := parseWindowsRelayCapacityOperatorCommand(valid); !ok {
		t.Fatal("exact operator scope was rejected")
	}
	for name, raw := range map[string]string{
		"foreign action":   strings.Replace(valid, "prepare-native", "activate-native", 1),
		"invalid scope":    strings.Replace(valid, "pawtalk-123456789abc", "pawtalk-zzzzzzzzzzzz", 1),
		"extra field":      strings.Replace(valid, `"action":`, `"unexpected":1,"action":`, 1),
		"duplicate action": strings.Replace(valid, `"action":`, `"action":"prepare-native","action":`, 1),
		"noncanonical":     " " + valid,
	} {
		t.Run(name, func(t *testing.T) {
			if _, ok := parseWindowsRelayCapacityOperatorCommand(raw); ok {
				t.Fatal("operator scope changed")
			}
		})
	}
}

func TestWindowsRelayCapacityOperatorDeniesMissingPinnedProcessAndChangedArtifact(t *testing.T) {
	owner := &windowsRelayResidentOwner{root: t.TempDir(), life: t.Context()}
	if _, err := owner.prepareCapacityNative(t.Context(), testWindowsRelayCapacityOperatorCommand(),
		func() bool { return true }); err == nil {
		t.Fatal("operator request without pinned Server was admitted")
	}
	prior := windowsRelayQualifiedInstalledPlan{root: `C:\PawTalk`, serverImage: `C:\PawTalk\server.exe`,
		stateBinding: strings.Repeat("a", 64), archiveSHA256: strings.Repeat("b", 64),
		binding: windowsRelayWorkerBinding{Project: "pawtalk-123456789abc", RelayID: strings.Repeat("c", 64),
			Generation: strings.Repeat("d", 64), RuntimeID: strings.Repeat("e", 32)}}
	current := prior
	current.binding.RuntimeID = strings.Repeat("f", 32)
	current.floorSHA256 = strings.Repeat("1", 64)
	if !windowsRelayCapacitySameInstalledPlan(prior, current) {
		t.Fatal("fresh qualified F was rejected solely for a new inspector nonce")
	}
	current.imageSHA256[0] ^= 1
	if windowsRelayCapacitySameInstalledPlan(prior, current) {
		t.Fatal("changed installed Server image was admitted")
	}
	current = prior
	current.binding.Generation = strings.Repeat("f", 64)
	if windowsRelayCapacitySameInstalledPlan(prior, current) {
		t.Fatal("changed Relay generation was admitted")
	}
}

func TestWindowsRelayCapacityLegacyPolicyReplyBindsCurrentHead(t *testing.T) {
	binding := windowsRelayWorkerBinding{Project: "pawtalk-123456789abc", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	secret := [32]byte{1, 2, 3}
	now := time.Now().UnixMilli()
	wire := testWindowsRelayDenyCapabilityWire(t, binding, secret, now)
	request, fields, err := verifyWindowsRelayDenyCapabilityRequest(wire, binding, secret, now)
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("d", 64)
	mac, err := windowsRelayHostFrameMAC(secret, windowsRelayDenyCapabilityResponseDomain,
		append(fields, "available", digest))
	if err != nil {
		t.Fatal(err)
	}
	reply, _ := json.Marshal(map[string]any{"version": 1, "status": "available", "policyDigest": digest,
		"mac": hex.EncodeToString(mac)})
	proof, err := verifyWindowsRelayCapacityLegacyPolicyReply(wire, reply, binding, secret, now)
	if err != nil || proof == nil || proof.policyDigest != digest || proof.f.operation != request.Head.Operation {
		t.Fatalf("fresh signed policy proof lost: %v", err)
	}
	bad := []byte(strings.Replace(string(reply), digest, strings.Repeat("e", 64), 1))
	if _, err := verifyWindowsRelayCapacityLegacyPolicyReply(wire, bad, binding, secret, now); err == nil {
		t.Fatal("tampered policy digest accepted")
	}
	if _, err := verifyWindowsRelayCapacityLegacyPolicyReply(wire, reply, binding, secret,
		request.ExpiresAtMS); err == nil {
		t.Fatal("expired policy proof accepted")
	}
	session, err := newWindowsRelayCommunityAuthoritySession(strings.Repeat("e", 64), binding, "",
		func(context.Context, []byte, func() bool) ([]byte, error) {
			return nil, errWindowsRelayCommunityAuthority
		})
	if err != nil {
		t.Fatal(err)
	}
	defer session.clear()
	if _, err := session.handle(t.Context(), []byte(`{"operation":"bootstrap","runtimeInstanceID":"`+session.runtimeID+`"}`),
		func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	// Model the legacy worker's exact reply. The resident verifies the wire
	// again before storing an immutable proof for the operator action.
	wire = testWindowsRelayDenyCapabilityWire(t, binding, session.secret, time.Now().UnixMilli())
	_, fields, err = verifyWindowsRelayDenyCapabilityRequest(wire, binding, session.secret, time.Now().UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	mac, _ = windowsRelayHostFrameMAC(session.secret, windowsRelayDenyCapabilityResponseDomain,
		append(fields, "available", digest))
	reply, _ = json.Marshal(map[string]any{"version": 1, "status": "available", "policyDigest": digest,
		"mac": hex.EncodeToString(mac)})
	session.exchange = func(context.Context, []byte, func() bool) ([]byte, error) { return reply, nil }
	if _, err := session.handle(t.Context(), wire, func() bool { return true }); err != nil ||
		session.policySnapshot.Load() == nil {
		t.Fatalf("legacy signed policy was not latched: %v", err)
	}
	if _, err := session.handle(t.Context(), []byte(`{"operation":"capacity-challenge"}`),
		func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if session.policySnapshot.Load() == nil {
		t.Fatal("same-head policy was lost before the following F observation")
	}
}
