//go:build windows

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestWindowsCapacityQuiesceV3ChecksCurrentPolicyDigest(t *testing.T) {
	store, session, signal := testWindowsQuiesceSession(t)
	f, policyDigest, err := session.readQuiesceSnapshot(t.Context(), store, true)
	if err != nil || !validHexID(policyDigest, 64) {
		t.Fatalf("v3 snapshot: %s, %v", policyDigest, err)
	}
	capabilities := 0
	exchange := func(_ context.Context, wire []byte) ([]byte, error) {
		var envelope struct {
			Operation string          `json:"operation"`
			Request   json.RawMessage `json:"request"`
		}
		if json.Unmarshal(wire, &envelope) != nil {
			t.Fatalf("bad envelope: %s", wire)
		}
		switch envelope.Operation {
		case relayDenyPolicyDiscovery:
			capabilities++
			var request struct {
				relayDenyPolicyRequest
				Head relayHostAuthorityHead `json:"head"`
			}
			if json.Unmarshal(envelope.Request, &request) != nil || request.Head != f {
				t.Fatalf("wrong v3 F: %s", wire)
			}
			fields := appendRelayDenyHead(request.relayDenyPolicyRequest.fields(), f)
			mac, err := relayDenyPolicyMAC(session.secret, relayDenyPolicyDiscovery, "response", append(fields, "available", policyDigest))
			if err != nil {
				t.Fatal(err)
			}
			return json.Marshal(map[string]any{"version": 1, "status": "available", "policyDigest": policyDigest,
				"mac": hex.EncodeToString(mac)})
		case "capacity-quiesce":
			if capabilities != 1 {
				t.Fatal("quiesce before fresh v3 proof")
			}
			var request relayWindowsCapacityQuiesceRequest
			if json.Unmarshal(envelope.Request, &request) != nil || request.PolicyDigest != policyDigest {
				t.Fatalf("wrong signed v3 digest: %s", wire)
			}
			return json.Marshal(struct {
				Operation    string `json:"operation"`
				Nonce        string `json:"nonce"`
				IntentDigest string `json:"intentDigest"`
				MAC          string `json:"mac"`
			}{"capacity-quiesced", request.Nonce, request.IntentDigest,
				relayWindowsSchemaMAC(session.secret, relayWindowsCapacityQuiesceResponseDomain,
					append(request.fields(), "QUIESCED")...)})
		default:
			t.Fatalf("unexpected operation %q", envelope.Operation)
		}
		return nil, nil
	}
	lease, err := session.quiesceCapacityCutoverWithExchange(t.Context(), store, signal, true, signal.runtimeID, exchange)
	if err != nil || lease == nil || capabilities != 1 {
		t.Fatalf("v3 quiesce: %v, proof calls %d", err, capabilities)
	}
	lease.releaseAfterShutdownOrAbort()
}

func TestWindowsCapacityQuiesceReusesOnlyFreshExactV3Proof(t *testing.T) {
	for _, variant := range []string{"exact", "wrong digest", "expired"} {
		t.Run(variant, func(t *testing.T) {
			store, session, signal := testWindowsQuiesceSession(t)
			f, digest, err := session.readQuiesceSnapshot(t.Context(), store, true)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			proof := verifiedRelayHostObservation{binding: session.binding, head: f,
				issuedAtMS:  now.Add(-time.Second).UnixMilli(),
				expiresAtMS: now.Add(4 * time.Second).UnixMilli(), deadline: now.Add(4 * time.Second)}
			if variant == "expired" {
				proof.deadline = now.Add(-time.Second)
			}
			if variant == "wrong digest" {
				session.policyProof.PolicyDigest = strings.Repeat("f", 64)
			} else {
				session.policyProof.PolicyDigest = digest
			}
			session.policyProof.Available = true
			session.policyProof.observation = proof
			called := 0
			exchange := func(_ context.Context, wire []byte) ([]byte, error) {
				called++
				var envelope struct {
					Operation string                             `json:"operation"`
					Request   relayWindowsCapacityQuiesceRequest `json:"request"`
				}
				if json.Unmarshal(wire, &envelope) != nil || envelope.Operation != "capacity-quiesce" {
					return nil, errRelayDenyPolicyWire
				}
				if envelope.Request.PolicyDigest != digest {
					t.Fatal("quiesce sent a foreign policy digest")
				}
				return json.Marshal(struct {
					Operation    string `json:"operation"`
					Nonce        string `json:"nonce"`
					IntentDigest string `json:"intentDigest"`
					MAC          string `json:"mac"`
				}{"capacity-quiesced", envelope.Request.Nonce, envelope.Request.IntentDigest,
					relayWindowsSchemaMAC(session.secret, relayWindowsCapacityQuiesceResponseDomain,
						append(envelope.Request.fields(), "QUIESCED")...)})
			}
			lease, err := session.quiesceCapacityCutoverWithExchange(t.Context(), store, signal,
				true, signal.runtimeID, exchange)
			if variant == "exact" {
				if err != nil || lease == nil || called != 1 {
					t.Fatalf("fresh exact proof rejected: lease=%v calls=%d err=%v", lease, called, err)
				}
				lease.releaseAfterShutdownOrAbort()
			} else if lease != nil || !errors.Is(err, errRelayDenyPolicyWire) || called != 1 {
				t.Fatalf("foreign or expired proof reused: lease=%v calls=%d err=%v", lease, called, err)
			}
		})
	}
}

func testWindowsQuiesceSession(t *testing.T) (*membershipStore, *relayWindowsOrdinaryAuthoritySession,
	*relayWindowsCapacityCutoverSignal) {
	t.Helper()
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	binding := relayHostBinding{Project: "pawtalk-123456789abc", RelayID: fixture.scope.RelayID,
		Generation: fixture.scope.GenerationID, RuntimeID: strings.Repeat("a", 32)}
	session := &relayWindowsOrdinaryAuthoritySession{binding: binding, secret: key}
	signal := &relayWindowsCapacityCutoverSignal{intentDigest: strings.Repeat("b", 64),
		operationID: strings.Repeat("c", 64), runtimeID: strings.Repeat("d", 64),
		deadline: time.Now().Add(4 * time.Second)}
	return fixture.runtime.store, session, signal
}

func TestWindowsCapacityCutoverSignalRequiresExactHostMAC(t *testing.T) {
	_, session, signal := testWindowsQuiesceSession(t)
	ready := struct {
		Operation         string `json:"operation"`
		Phase             string `json:"phase"`
		IntentDigest      string `json:"intentDigest"`
		OperationID       string `json:"operationID"`
		RuntimeInstanceID string `json:"runtimeInstanceID"`
		MAC               string `json:"mac"`
	}{"capacity-cutover-ready", "QUIESCE_REQUESTED", signal.intentDigest,
		signal.operationID, signal.runtimeID, ""}
	ready.MAC = relayWindowsSchemaMAC(session.secret, relayWindowsSchemaWaitDomain,
		ready.Phase, ready.IntentDigest, ready.OperationID, ready.RuntimeInstanceID)
	raw, _ := json.Marshal(ready)
	operation, decoded, err := decodeRelayWindowsCapacityAction(raw, session.secret, signal.runtimeID)
	if err != nil || operation != "" || decoded.intentDigest != signal.intentDigest || decoded.operationID != signal.operationID {
		t.Fatalf("signed cutover ready: %+v %v", decoded, err)
	}
	if operation, cutover, err := decodeRelayWindowsCapacityAction([]byte(`{"operation":"capacity-idle"}`),
		session.secret, signal.runtimeID); err != nil || operation != "" || cutover != nil {
		t.Fatalf("idle became authority: %q %+v %v", operation, cutover, err)
	}
	if operation, cutover, err := decodeRelayWindowsCapacityAction([]byte(`{"operation":"capacity-busy"}`),
		session.secret, signal.runtimeID); !errors.Is(err, errRelayWindowsCapacityBusy) || operation != "" || cutover != nil {
		t.Fatalf("busy became authority: %q %+v %v", operation, cutover, err)
	}
	ready.Operation = "capacity-ready"
	ready.Phase = "RUNTIME_REBOUND"
	ready.MAC = relayWindowsSchemaMAC(session.secret, relayWindowsSchemaWaitDomain,
		ready.Phase, ready.IntentDigest, ready.OperationID, ready.RuntimeInstanceID)
	native, _ := json.Marshal(ready)
	if operation, cutover, err := decodeRelayWindowsCapacityAction(native, session.secret, signal.runtimeID); err != nil || operation != ready.OperationID || cutover != nil {
		t.Fatalf("native rebound misrouted: %q %+v %v", operation, cutover, err)
	}
	ready.Operation = "capacity-cutover-ready"
	ready.Phase = "QUIESCE_REQUESTED"
	ready.OperationID = strings.Repeat("e", 64)
	tampered, _ := json.Marshal(ready)
	if _, err := decodeRelayWindowsCapacityCutoverSignal(tampered, session.secret, signal.runtimeID); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("accepted changed operation: %v", err)
	}
	if _, err := decodeRelayWindowsCapacityCutoverSignal(raw, session.secret, strings.Repeat("f", 64)); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("accepted another runtime: %v", err)
	}
}

func TestWindowsCapacityQuiesceHoldsFenceAndUsesExactF(t *testing.T) {
	store, session, signal := testWindowsQuiesceSession(t)
	var sent relayWindowsCapacityQuiesceRequest
	exchange := func(_ context.Context, wire []byte) ([]byte, error) {
		if store.relayEffectFence().TryLock() {
			store.relayEffectFence().Unlock()
			t.Fatal("quiesce exchanged without holding room fence")
		}
		var envelope struct {
			Operation string                             `json:"operation"`
			Request   relayWindowsCapacityQuiesceRequest `json:"request"`
		}
		if err := json.Unmarshal(wire, &envelope); err != nil || envelope.Operation != "capacity-quiesce" {
			t.Fatalf("wrong quiesce frame: %s, %v", wire, err)
		}
		sent = envelope.Request
		if sent.Project != session.binding.Project || sent.RelayID != session.binding.RelayID ||
			sent.Generation != session.binding.Generation || sent.RuntimeID != session.binding.RuntimeID ||
			sent.RuntimeInstanceID != signal.runtimeID || sent.IntentDigest != signal.intentDigest ||
			sent.OperationID != signal.operationID || sent.PolicyDigest != "" ||
			sent.FRevision != "1" || !validHexID(sent.FDigest, 64) ||
			sent.MAC != relayWindowsSchemaMAC(session.secret, relayWindowsCapacityQuiesceRequestDomain, sent.fields()...) {
			t.Fatalf("wrong signed F/identity: %+v", sent)
		}
		answer := struct {
			Operation    string `json:"operation"`
			Nonce        string `json:"nonce"`
			IntentDigest string `json:"intentDigest"`
			MAC          string `json:"mac"`
		}{"capacity-quiesced", sent.Nonce, sent.IntentDigest,
			relayWindowsSchemaMAC(session.secret, relayWindowsCapacityQuiesceResponseDomain,
				append(sent.fields(), "QUIESCED")...)}
		return json.Marshal(answer)
	}
	lease, err := session.quiesceCapacityCutoverWithExchange(t.Context(), store, signal, false, signal.runtimeID, exchange)
	if err != nil || lease == nil {
		t.Fatalf("quiesce: %v", err)
	}
	if store.relayEffectFence().TryLock() {
		store.relayEffectFence().Unlock()
		t.Fatal("quiesce released fence before old process shutdown")
	}
	lease.releaseAfterShutdownOrAbort()
	if !store.relayEffectFence().TryLock() {
		t.Fatal("fence retained after explicit release")
	}
	store.relayEffectFence().Unlock()
	if again, err := session.quiesceCapacityCutoverWithExchange(t.Context(), store, signal, false, signal.runtimeID, exchange); again != nil || !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("reused cutover signal: lease=%v error=%v", again, err)
	}
}

func TestWindowsCapacityQuiesceAmbiguousAnswerRetainsFence(t *testing.T) {
	for _, reason := range []string{"reply lost after durable Host write", "Host rejected after valid request, before marker"} {
		t.Run(reason, func(t *testing.T) {
			store, session, signal := testWindowsQuiesceSession(t)
			lease, err := session.quiesceCapacityCutoverWithExchange(t.Context(), store, signal, false, signal.runtimeID,
				func(context.Context, []byte) ([]byte, error) { return nil, errors.New(reason) })
			if lease == nil || !errors.Is(err, errRelayHostObservationDenied) {
				t.Fatalf("post-send failure: %v", err)
			}
			if store.relayEffectFence().TryLock() {
				store.relayEffectFence().Unlock()
				t.Fatal("post-send failure released fence before exact-old SCM stop")
			}
			lease.releaseAfterShutdownOrAbort()
		})
	}
}

func TestWindowsCapacityQuiesceRejectsStaleSignalBeforeFence(t *testing.T) {
	store, session, signal := testWindowsQuiesceSession(t)
	signal.deadline = time.Now().Add(-time.Second)
	lease, err := session.quiesceCapacityCutoverWithExchange(t.Context(), store, signal, false, signal.runtimeID,
		func(context.Context, []byte) ([]byte, error) { t.Fatal("stale signal reached Host"); return nil, nil })
	if lease != nil || !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("stale signal: %v", err)
	}
	if !store.relayEffectFence().TryLock() {
		t.Fatal("stale signal occupied fence")
	}
	store.relayEffectFence().Unlock()
}
