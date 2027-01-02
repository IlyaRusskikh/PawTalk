package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestStoppedRelayV2SnapshotNeverOpensOriginalBroker(t *testing.T) {
	ctx := t.Context()
	scope, legacy := testEmbeddedRelayBrokerConfig(t, "e")
	v2 := legacy
	var err error
	v2.StreamID, err = relaypolicy.DeviceMailboxBrokerStreamV2ID(scope)
	if err != nil {
		t.Fatal(err)
	}
	v2.MaxRecords, v2.MaxBytes = 4, 64<<10
	first := relaypolicy.FirstContactBrokerBudget{MaxEnvelopeBytes: 32, MaxReservedBytes: 32, MaxReservations: 1}
	_, firstBytes, err := first.Capacity(legacy.PayloadOverheadBytes, legacy.MarkerBytes)
	if err != nil {
		t.Fatal(err)
	}
	approved := relaypolicy.DeviceMailboxBudgetSplitApproval{PreviousV1: legacy, NextV1: legacy, V2: v2,
		MailboxBytes: legacy.MaxBytes + v2.MaxBytes, QueueMaxReservations: 6,
		QueueMaxRetainedReservations: 6, QueueMaxReservedBytes: 4096,
		FirstContactBytes: firstBytes, TotalStoreBytes: legacy.MaxBytes + v2.MaxBytes + firstBytes}
	approved.DecisionDigest, err = relaypolicy.DeviceMailboxBudgetSplitDigest(scope, approved)
	if err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(parent, "generation")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	broker, err := openEmbeddedRelayBrokerForOwnerV2(ctx, source, scope, legacy, v2, 4096, &first, true, true)
	if err != nil {
		t.Fatal(err)
	}
	key := relayJetStreamTestKey("immutable source ciphertext")
	if err := broker.PutIfAbsent(ctx, key, []byte("ciphertext"), time.Now().Add(time.Hour).Truncate(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	physicalLive, err := broker.observeRelayV2PhysicalConfig(ctx, scope, approved, 4096, first)
	if err != nil || len(physicalLive) != 64 {
		t.Fatalf("live physical sample: %s %v", physicalLive, err)
	}
	var hostKey [32]byte
	hostKey[0] = 9
	binding := relayHostBinding{Project: "pawtalk-000000000001", RelayID: scope.RelayID,
		Generation: scope.GenerationID, RuntimeID: strings.Repeat("c", 32)}
	head := relayHostAuthorityHead{Revision: 7, Operation: strings.Repeat("d", 64), Digest: strings.Repeat("e", 64)}
	clock := func() time.Time { return time.UnixMilli(1800000000000) }
	steps := 0
	exchange := func(_ context.Context, wire []byte) ([]byte, error) {
		var outer struct {
			Operation string          `json:"operation"`
			Request   json.RawMessage `json:"request"`
		}
		if err := json.Unmarshal(wire, &outer); err != nil {
			t.Fatal(err)
		}
		steps++
		if steps == 1 {
			if outer.Operation != relayV2BrokerStatusBeginOperation {
				t.Fatal("wrong begin operation")
			}
			var request relayV2BrokerStatusBeginRequest
			if err := json.Unmarshal(outer.Request, &request); err != nil {
				t.Fatal(err)
			}
			mac, err := request.mac(hostKey)
			if err != nil || request.MAC != hex.EncodeToString(mac) {
				t.Fatal("unauthenticated begin")
			}
			response := relayV2BrokerStatusBeginResponse{Version: 1, Nonce: request.Nonce,
				Challenge: strings.Repeat("2", 64), ExpiresAtMS: request.IssuedAtMS + 4000}
			fields := append(request.fields(), response.Challenge, "1800000004000")
			mac, err = relayHostMAC(hostKey, append([]string{relayV2BrokerStatusBeginResponseDomain}, fields...)...)
			if err != nil {
				t.Fatal(err)
			}
			response.MAC = hex.EncodeToString(mac)
			encoded, _ := json.Marshal(response)
			return encoded, nil
		}
		if steps != 2 || outer.Operation != relayV2BrokerStatusFinishOperation {
			t.Fatal("wrong finish operation")
		}
		var request relayV2BrokerStatusFinishRequest
		if err := json.Unmarshal(outer.Request, &request); err != nil {
			t.Fatal(err)
		}
		mac, err := request.mac(hostKey)
		if err != nil || request.MAC != hex.EncodeToString(mac) || request.PhysicalDigest != physicalLive {
			t.Fatal("unauthenticated or mismatched live broker sample")
		}
		response := relayV2BrokerStatusFinishResponse{Version: 1, Nonce: request.Nonce,
			Challenge: request.Challenge, PhysicalDigest: request.PhysicalDigest, BrokerReady: true}
		mac, err = relayHostMAC(hostKey, append([]string{relayV2BrokerStatusFinishResponseDomain}, request.fields()...)...)
		if err != nil {
			t.Fatal(err)
		}
		response.MAC = hex.EncodeToString(mac)
		encoded, _ := json.Marshal(response)
		return encoded, nil
	}
	if err := requestRelayV2BrokerLiveStatus(ctx, binding, head, hostKey, scope, approved, 4096,
		first, broker, exchange, clock); err != nil || steps != 2 {
		t.Fatalf("live challenge exchange: %v, steps=%d", err, steps)
	}
	wrong := approved
	wrong.V2.MaxBytes--
	if _, err := broker.observeRelayV2PhysicalConfig(ctx, scope, wrong, 4096, first); err == nil {
		t.Fatal("changed live v2 capacity accepted")
	}
	broker.Close()
	if _, err := broker.observeRelayV2PhysicalConfig(ctx, scope, approved, 4096, first); err == nil {
		t.Fatal("closed broker reported ready")
	}
	steps = 0
	if err := requestRelayV2BrokerLiveStatus(ctx, binding, head, hostKey, scope, approved, 4096,
		first, broker, exchange, clock); err == nil || steps != 1 {
		t.Fatalf("closed broker completed Host finish: %v, steps=%d", err, steps)
	}
	if runtime.GOOS == "windows" {
		// Windows permits ciphertext copies only below the pinned installed
		// Manager directory with LocalSystem/service ACLs. t.TempDir cannot
		// satisfy that boundary; the LocalSystem SCM fixture covers the
		// positive stopped-copy path on Windows.
		if _, cleanup, err := copyStoppedRelayV2BrokerSnapshot(ctx, source, 16<<20); err == nil {
			cleanup()
			t.Fatal("unprotected Windows snapshot source accepted")
		}
		return
	}
	before, err := scanRelayV2BrokerSnapshot(ctx, source, 16<<20)
	if err != nil {
		t.Fatal(err)
	}
	copyDir, cleanup, err := copyStoppedRelayV2BrokerSnapshot(ctx, source, 16<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	verified, err := openEmbeddedRelayBrokerForOwnerV2(ctx, copyDir, scope, legacy, v2, 4096, &first, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if !verified.V2Ready() {
		t.Fatal("copied v2 stream unavailable")
	}
	if record, err := verified.Lookup(ctx, key); err != nil || record == nil {
		t.Fatalf("copied v1 ciphertext missing: %v", err)
	}
	verified.Close()
	after, err := scanRelayV2BrokerSnapshot(ctx, source, 16<<20)
	if err != nil || !sameRelayV2BrokerSnapshotManifest(before, after) || !sameRelayV2BrokerSnapshotIdentity(before, after) {
		t.Fatal("original broker changed during snapshot verification")
	}
	physicalDigest, err := verifyStoppedRelayV2BrokerPhysical(ctx, source, scope, approved, 4096, first)
	if err != nil || len(physicalDigest) != 64 {
		t.Fatalf("physical verify: %s %v", physicalDigest, err)
	}
	bad := approved
	bad.NextV1.MaxBytes--
	if _, err := verifyStoppedRelayV2BrokerPhysical(ctx, source, scope, bad, 4096, first); err == nil {
		t.Fatal("changed physical budget accepted")
	}
	cleanup()
	if _, err := os.Stat(copyDir); !os.IsNotExist(err) {
		t.Fatalf("verification snapshot retained: %v", err)
	}
}

func TestRelayV2PhysicalConfigDigestCrossLanguageVector(t *testing.T) {
	digest, err := relayV2PhysicalConfigDigest(strings.Repeat("a", 64), 1024)
	if err != nil || digest != "97d22dd9d5bb43f20b07d9930fe289a15e624bc34e4c80d8b8d412390fdc4b2f" {
		t.Fatalf("physical digest vector: %q, %v", digest, err)
	}
}

func TestStoppedRelayV2SnapshotRejectsUnboundedOrLinkedSource(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(parent, "source")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "data"), []byte("ciphertext"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, cleanup, err := copyStoppedRelayV2BrokerSnapshot(context.Background(), source, 4); err == nil {
		cleanup()
		t.Fatal("over-budget snapshot accepted")
	}
	if err := os.Symlink(filepath.Join(source, "data"), filepath.Join(source, "link")); err == nil {
		if _, cleanup, err := copyStoppedRelayV2BrokerSnapshot(context.Background(), source, 4096); err == nil {
			cleanup()
			t.Fatal("linked snapshot source accepted")
		}
	}
	alias := filepath.Join(parent, "alias")
	if err := os.Symlink(source, alias); err == nil {
		if _, cleanup, err := copyStoppedRelayV2BrokerSnapshot(context.Background(), alias, 4096); err == nil {
			cleanup()
			t.Fatal("unleased source symlink accepted")
		}
	}
}

func TestStoppedRelayV2SnapshotRejectsUnprotectedParent(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0755); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(parent, "source")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "ciphertext"), []byte("ciphertext"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, cleanup, err := copyStoppedRelayV2BrokerSnapshot(t.Context(), source, 4096); err == nil {
		cleanup()
		t.Fatal("unprotected snapshot parent accepted")
	}
}
