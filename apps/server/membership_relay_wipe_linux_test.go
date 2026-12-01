package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRelayWipeWorkerRequiresPermitAndResumesOnlyExactGeneration(t *testing.T) {
	root, host, config := newRelayResetWorkerTestFixture(t)
	previous := host.prior
	other := host.fixture.successor.scope
	lease := openRelayPayloadTestLease(t, root)
	dirs, err := lease.openGeneration(other)
	if err != nil {
		t.Fatal(err)
	}
	writeRelayPayloadTestFile(t, filepath.Join(dirs.broker, "other-generation"), "preserved other generation")
	if err := lease.close(); err != nil {
		t.Fatal(err)
	}
	binding := config.Binding
	binding.RelayID, binding.Generation = previous.RelayID, previous.GenerationID
	input := relayWipeInput{Binding: binding, Head: host.old, Operation: strings.Repeat("9", 64), Nonce: config.Nonce,
		Key: hex.EncodeToString(host.secret[:])}
	run := func(proposal relayWipeInput, permit bool) ([]string, error) {
		t.Helper()
		stream := &relayResetWorkerTestStream{}
		if err := json.NewEncoder(&stream.input).Encode(proposal); err != nil {
			t.Fatal(err)
		}
		var phases []string
		stream.respond = func(frame relayResetWorkerFrame) (any, error) {
			phases = append(phases, frame.Operation)
			if lease, err := acquireRelayPayloadLease(root); lease != nil || !errors.Is(err, errRelayPayloadBusy) {
				t.Fatalf("wipe released the exact volume lease during %s: %v", frame.Operation, err)
			}
			want, err := relayWipeMAC(proposal, host.secret, frame.Operation)
			if err != nil || frame.MAC != hex.EncodeToString(want) {
				t.Fatalf("invalid authenticated phase %q: %v", frame.Operation, err)
			}
			if frame.Operation != "ready" {
				return nil, nil
			}
			key, err := relayWipeMAC(proposal, host.secret, "permit")
			if err != nil {
				return nil, err
			}
			if !permit {
				key[0] ^= 0xff
			}
			return relayResetWorkerFrame{Operation: "permit", MAC: hex.EncodeToString(key)}, nil
		}
		err := runRelayWipeWorker(t.Context(), root, &stream.input, stream)
		return phases, err
	}
	oldDir := relayPayloadTestScopePath(root, previous)
	queued := filepath.Join(oldDir, "active", "broker", "queued-canary")
	if phases, err := run(input, false); !errors.Is(err, errRelayWipe) || strings.Join(phases, ",") != "ready" {
		t.Fatalf("wipe without Host permit = %v, %v", phases, err)
	}
	expectRelayPayloadTestFile(t, queued, "synthetic broker bytes")
	if err := os.Symlink(filepath.Join(root, "community-sentinel"), filepath.Join(oldDir, "active", "broker", "bad-link")); err != nil {
		t.Fatal(err)
	}
	if phases, err := run(input, true); !errors.Is(err, errRelayWipe) || strings.Join(phases, ",") != "ready" {
		t.Fatalf("unsafe partial wipe = %v, %v", phases, err)
	}
	expectRelayPayloadTestFile(t, filepath.Join(root, "community-sentinel"), "synthetic Community file")
	if err := os.Remove(filepath.Join(oldDir, "retired", "broker", "bad-link")); err != nil {
		t.Fatal(err)
	}
	whoElse := input
	whoElse.Operation = strings.Repeat("8", 64)
	if phases, err := run(whoElse, true); !errors.Is(err, errRelayWipe) || strings.Join(phases, ",") != "ready" {
		t.Fatalf("foreign wipe replay = %v, %v", phases, err)
	}
	expectRelayPayloadTestFile(t, filepath.Join(oldDir, "retired", "broker", "queued-canary"), "synthetic broker bytes")
	for i := 0; i < 2; i++ {
		if phases, err := run(input, true); err != nil || strings.Join(phases, ",") != "ready,complete" {
			t.Fatalf("exact wipe resume %d = %v, %v", i, phases, err)
		}
	}
	expectNoRelayPayloadTestPath(t, filepath.Join(oldDir, "active"))
	expectNoRelayPayloadTestPath(t, filepath.Join(oldDir, "retired", "broker"))
	expectNoRelayPayloadTestPath(t, filepath.Join(oldDir, "retired", "attachments"))
	expectRelayPayloadTestFile(t, filepath.Join(root, "community-sentinel"), "synthetic Community file")
	expectRelayPayloadTestFile(t, filepath.Join(relayPayloadTestScopePath(root, other), "active", "broker", "other-generation"), "preserved other generation")
	tx := host.fixture.tx(t)
	defer tx.Rollback()
	if _, err := host.fixture.previous.current(t.Context(), tx); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("original authority did not fail closed after wipe: %v", err)
	}
}
