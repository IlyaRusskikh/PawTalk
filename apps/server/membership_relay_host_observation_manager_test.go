package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayHostObservationMatchesRealManagerProof(t *testing.T) {
	executable := os.Getenv("PAWTALK_PYTHON")
	if executable == "" {
		var err error
		executable, err = exec.LookPath("python3")
		if err != nil || strings.Contains(strings.ToLower(executable), "windowsapps") {
			t.Skip("Python 3 is required for the Manager cross-runtime observation test")
		}
	}
	source, err := filepath.Abs("../manager/linux")
	if err != nil {
		t.Fatal(err)
	}
	// The fixture uses the real Manager authority writer, with isolated temp
	// state and a synthetic approved artifact/admin. Only this loopback child
	// receives the ephemeral fixture key via stdin.
	const python = `
import json
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, sys.argv[1])
from pawtalk_manager import controller, release
from pawtalk_manager.config import save

fixture = json.load(sys.stdin)
manager = controller.Controller(Path(sys.argv[2]))
manager.directory.mkdir(parents=True, exist_ok=True)
scope = fixture['binding']
digest = 'sha256:' + 'a' * 64
windows = 'b' * 64
save(manager.state_file, {'project': scope['project'], 'image': release.IMAGE + '@' + digest,
    'windows': {'sha256': windows}})
authority = manager.relay_recovery

with patch.object(controller, 'admin', return_value=True), patch.object(
        release, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {digest: 2}, 'windows': {windows: 2}}):
    authority.provision(scope['generation'], 2, fixture['initial'])
    if fixture['phase'] != 'clean':
        authority.prepare(scope['project'], scope['generation'], fixture['initial'], fixture['next'])
        if fixture['phase'] == 'advanced':
            authority.finalize(scope['project'], scope['generation'], fixture['next'])
    try:
        proof = authority.observe_runtime(scope, fixture['request'], bytes.fromhex(fixture['key']), fixture['nowMs'])
    except (ValueError, PermissionError):
        print(json.dumps({'denied': True}))
    else:
        print(json.dumps(proof))
`
	key := [32]byte{1, 2, 3}
	project := "pawtalk-" + strings.Repeat("1", 12)
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("2", 64), GenerationID: strings.Repeat("3", 64)}
	initial := relayHostAuthorityHead{Revision: 1, Operation: strings.Repeat("5", 64), Digest: strings.Repeat("6", 64)}
	next := relayHostAuthorityHead{Revision: 2, Operation: strings.Repeat("7", 64), Digest: strings.Repeat("8", 64)}
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	limits := relaySessionLimits{MaxPending: 1, MaxActive: 1, ChallengeTTL: time.Minute, SessionTTL: time.Minute}
	deny := func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope,
		relaySessionClaim, relayRequestScope, time.Time) (relaySessionAuthority, error) {
		return relaySessionAuthority{}, errRelaySessionDenied
	}
	runtime, err := newRelaySessionRuntime(scope, limits, clock, deny)
	if err != nil {
		t.Fatal(err)
	}
	binding := runtime.hostBinding(project)
	for _, test := range []struct {
		name, phase string
		head        relayHostAuthorityHead
		denied      bool
	}{
		{"exact committed host head", "clean", initial, false},
		{"pending host transition", "pending", initial, true},
		{"restored Server head", "advanced", initial, true},
		{"fresh committed successor", "advanced", next, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			exchange := func(ctx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
				input, err := json.Marshal(map[string]any{"binding": binding, "initial": initial, "next": next,
					"phase": test.phase, "key": hex.EncodeToString(key[:]), "request": request, "nowMs": now.UnixMilli()})
				if err != nil {
					return relayHostObservationResponse{}, err
				}
				child := exec.CommandContext(ctx, executable, "-B", "-I", "-c", python, source, directory)
				child.Stdin = bytes.NewReader(input)
				output, err := child.Output()
				if err != nil {
					if failure, ok := err.(*exec.ExitError); ok {
						t.Logf("Manager fixture failed: %s", failure.Stderr)
					}
					return relayHostObservationResponse{}, err
				}
				var wire struct {
					relayHostObservationResponse
					Denied bool `json:"denied"`
				}
				if err := json.Unmarshal(output, &wire); err != nil {
					return relayHostObservationResponse{}, err
				}
				if wire.Denied {
					return relayHostObservationResponse{}, errRelayHostObservationDenied
				}
				return wire.relayHostObservationResponse, nil
			}
			observation, err := queryRelayHostObservation(t.Context(), binding, test.head, key,
				clock, exchange)
			if test.denied {
				if !errors.Is(err, errRelayHostObservationDenied) {
					t.Fatalf("expected host denial, got %v", err)
				}
				return
			}
			if err != nil || !runtime.matchesHostObservation(project, test.head, observation) {
				t.Fatalf("expected exact committed proof from Python Manager, got %v", err)
			}
			restarted, err := newRelaySessionRuntime(scope, limits, clock, deny)
			if err != nil || restarted.matchesHostObservation(project, test.head, observation) {
				t.Fatalf("proof for another runtime was accepted: %v", err)
			}
		})
	}
}
