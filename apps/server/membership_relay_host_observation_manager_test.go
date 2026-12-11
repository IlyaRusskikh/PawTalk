package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func relayManagerPython(t *testing.T) (executable, source string) {
	t.Helper()
	executable = os.Getenv("PAWTALK_PYTHON")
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
	return executable, source
}

// The fixture uses the real Manager authority writer, with isolated temp
// state and a synthetic approved artifact/admin. Only this test child
// receives the ephemeral fixture key via stdin.
const relayManagerAuthorityFixture = `
import json
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, sys.argv[1])
from pawtalk_manager import controller, platforms, release
from pawtalk_manager.config import save
from types import SimpleNamespace

fixture = json.load(sys.stdin)
manager = controller.Controller(Path(sys.argv[2]))
fixture_root = manager.root.resolve()
def fixture_host(operation, path):
    # This child tests Manager authority state, not the installed ACL broker.
    # Permit only the expected secure-tree call inside its isolated temp root.
    if operation != 'secure-tree' or not Path(path).resolve().is_relative_to(fixture_root):
        raise AssertionError('unexpected host operation or path in Manager fixture')
    return SimpleNamespace(returncode=0)
scope = fixture['binding']
phase = fixture['phase']
digest = 'sha256:' + 'a' * 64
windows = 'b' * 64
authority = manager.relay_recovery

with patch.object(controller, 'admin', return_value=True), patch.object(
        platforms, 'host', side_effect=fixture_host), patch.object(
        release, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {digest: 2}, 'windows': {windows: 2}}):
    if phase in ('clean', 'pending', 'advanced', 'provision', 'genesis-provision'):
        manager.directory.mkdir(parents=True, exist_ok=True)
        save(manager.state_file, {'project': scope['project'], 'image': release.IMAGE + '@' + digest,
            'windows': {'sha256': windows}})
        if phase != 'genesis-provision':
            state = authority.provision(scope['generation'], 2, fixture['initial'])
        elif sys.platform == 'linux':
            initial = fixture['initial']
            with patch.object(manager, 'config', return_value={}), patch.object(
                    manager.runtime, 'relay_genesis_plan', return_value=json.dumps(initial).encode()), patch.object(
                        controller.secrets, 'token_hex', return_value=initial['operation']):
                state = manager.provision_relay_authority(scope['relayId'], scope['generation'])
        else:
            with controller.lock(authority.lock_file, timeout=5):
                installed = authority._unused_installation_locked()
                state = authority._provision_locked(installed, scope['generation'], 2, fixture['initial'], allow_genesis=True)
    if phase == 'reset-stage':
        manager.directory.mkdir(parents=True, exist_ok=True)
        save(manager.state_file, {'project': scope['project'], 'image': release.IMAGE + '@' + digest,
            'windows': {'sha256': windows}})
        previous = fixture['previous']
        with controller.lock(authority.lock_file, timeout=5):
            installed = authority._unused_installation_locked()
            authority._provision_locked(installed, previous['generation'], 2, fixture['previousHead'],
                                         relay_id=previous['relayId'])
            authority._quarantine_restore_locked()
        authority.stage_reset(scope['project'], previous['relayId'], previous['generation'],
                              scope['relayId'], scope['generation'], fixture['initial'], lambda: None)
        state = release.read_relay_recovery_floor(manager.directory)['authority']
    if phase in ('pending', 'advanced', 'prepare'):
        state = authority.prepare(scope['project'], scope['generation'], fixture['initial'], fixture['next'])
    if phase in ('advanced', 'finalize'):
        state = authority.finalize(scope['project'], scope['generation'], fixture['next'])
    if phase in ('clean', 'pending', 'advanced', 'observe', 'transition', 'genesis', 'reset'):
        try:
            exchange = {'transition': authority.transition_runtime, 'observe': authority.observe_runtime}.get(phase, authority.observe_runtime)
            if phase == 'genesis':
                exchange = authority.authorize_genesis_runtime
            elif phase == 'reset':
                exchange = authority.reset_runtime
            proof = exchange(scope, fixture['request'], bytes.fromhex(fixture['key']), fixture['nowMs'])
        except (ValueError, PermissionError):
            print(json.dumps({'denied': True}))
        else:
            print(json.dumps(proof))
    else:
        print(json.dumps(state))
`

type relayManagerFixtureResponse struct {
	relayHostObservationResponse
	Denied    bool                    `json:"denied"`
	Committed relayHostAuthorityHead  `json:"committed"`
	Pending   *relayHostAuthorityHead `json:"pending"`
}

func TestRelayAuthorityGateCoordinatesRealManagerAndClosesOnLostFinalize(t *testing.T) {
	executable, source := relayManagerPython(t)
	directory := t.TempDir()
	fixture := newRelayRosterTestFixture(t)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 32}
	genesis := testRelayAuthorityGenesis(t, fixture, authority)
	project := "pawtalk-123456789abc"
	runtime := fixture.runtime(t, nil)
	binding := runtime.hostBinding(project)
	clock := func() time.Time { return fixture.now }
	secret := [32]byte{7, 8, 9}
	key := hex.EncodeToString(secret[:])
	ctx := t.Context()
	provisioned, err := runRelayManagerAuthorityFixture(t, ctx, executable, source, directory,
		map[string]any{"binding": binding, "phase": "provision", "initial": genesis})
	if err != nil || provisioned.Committed != genesis || provisioned.Pending != nil {
		t.Fatalf("provision Manager at Server genesis: %v", err)
	}
	exchange := func(ctx context.Context, phase string, request any) (relayHostObservationResponse, error) {
		wire, err := runRelayManagerAuthorityFixture(t, ctx, executable, source, directory,
			map[string]any{"binding": binding, "phase": phase, "request": request, "key": key, "nowMs": fixture.now.UnixMilli()})
		return wire.relayHostObservationResponse, err
	}
	observe := func(ctx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
		return exchange(ctx, "observe", request)
	}
	var actions []string
	loseFinalize := false
	lost := errors.New("fixture lost finalize acknowledgment")
	transition := func(ctx context.Context, request relayHostTransitionRequest) (relayHostObservationResponse, error) {
		actions = append(actions, request.Action)
		response, err := exchange(ctx, "transition", request)
		if err == nil && loseFinalize && request.Action == "finalize" {
			return relayHostObservationResponse{}, lost
		}
		return response, err
	}
	gate := relayAuthorityGate{authority: authority, runtime: runtime, project: project, secret: secret,
		clock: clock, observe: observe, transition: transition}
	first, err := gate.change(ctx, strings.Repeat("b", 64), relayAuthorityTestGrantMutation(fixture, "first-coordinated-grant"))
	if err != nil || first.Revision != 2 {
		t.Fatalf("authenticated transition = (%+v, %v)", first, err)
	}
	expectRelayAuthorityCurrent(t, fixture, authority, first, nil)
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM relay_admission_grants WHERE grant_id='first-coordinated-grant'").Scan(&count); err != nil {
			return err
		}
		if count != 1 {
			return errors.New("verified writer did not contain the coordinated grant")
		}
		return nil
	}); err != nil {
		t.Fatalf("protected work after clean coordination: %v", err)
	}

	loseFinalize = true
	second, err := authority.plan(ctx, first, strings.Repeat("c", 64), relayAuthorityTestGrantMutation(fixture, "second-coordinated-grant"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gate.change(ctx, second.Operation, relayAuthorityTestGrantMutation(fixture, "second-coordinated-grant")); err == nil {
		t.Fatal("lost finalize acknowledgment was reported as success")
	}
	if !slices.Equal(actions, []string{"prepare", "finalize", "prepare", "finalize"}) {
		t.Fatalf("unexpected Manager transitions: %v", actions)
	}
	expectRelayAuthorityCurrent(t, fixture, authority, second, nil)
	expectRelayAuthorityGrantCount(t, fixture, 2)
	if _, err := queryRelayHostObservation(ctx, binding, second, secret, clock, observe); err != nil {
		t.Fatalf("Manager did not independently confirm the committed successor after the lost reply: %v", err)
	}
	if err := gate.withCurrent(ctx, func(context.Context, *sql.Tx) error {
		t.Error("protected work ran after the coordinator lost finalize acknowledgment")
		return nil
	}); err == nil {
		t.Fatal("coordinator did not stay closed after losing finalize acknowledgment")
	}
}

func runRelayManagerAuthorityFixture(t *testing.T, ctx context.Context, executable, source, directory string,
	fixture map[string]any) (relayManagerFixtureResponse, error) {
	t.Helper()
	var wire relayManagerFixtureResponse
	input, err := json.Marshal(fixture)
	if err != nil {
		return wire, err
	}
	child := exec.CommandContext(ctx, executable, "-B", "-I", "-c", relayManagerAuthorityFixture, source, directory)
	child.Stdin = bytes.NewReader(input)
	output, err := child.Output()
	if err != nil {
		if failure, ok := err.(*exec.ExitError); ok {
			t.Logf("Manager fixture failed: %s", failure.Stderr)
		}
		return wire, err
	}
	if err := json.Unmarshal(output, &wire); err != nil {
		return wire, err
	}
	if wire.Denied {
		return wire, errRelayHostObservationDenied
	}
	return wire, nil
}

func TestRelayHostObservationMatchesRealManagerProof(t *testing.T) {
	executable, source := relayManagerPython(t)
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
	store := newRelaySessionTestFixture(t).store
	runtime, err := newRelaySessionRuntime(store, scope, limits, clock, deny)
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
				wire, err := runRelayManagerAuthorityFixture(t, ctx, executable, source, directory,
					map[string]any{"binding": binding, "initial": initial, "next": next,
						"phase": test.phase, "key": hex.EncodeToString(key[:]), "request": request, "nowMs": now.UnixMilli()})
				return wire.relayHostObservationResponse, err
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
			restarted, err := newRelaySessionRuntime(store, scope, limits, clock, deny)
			if err != nil || restarted.matchesHostObservation(project, test.head, observation) {
				t.Fatalf("proof for another runtime was accepted: %v", err)
			}
		})
	}
}

func TestRelayAuthorityTransitionMatchesRealManager(t *testing.T) {
	executable, source := relayManagerPython(t)
	ctx := t.Context()
	directory := t.TempDir()
	project := "pawtalk-" + strings.Repeat("1", 12)
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("2", 64), GenerationID: strings.Repeat("3", 64)}
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	deny := func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope,
		relaySessionClaim, relayRequestScope, time.Time) (relaySessionAuthority, error) {
		return relaySessionAuthority{}, errRelaySessionDenied
	}
	store, err := openMembershipStore(filepath.Join(directory, "server.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.db.Close() })
	runtime, err := newRelaySessionRuntime(store, scope, relaySessionLimits{
		MaxPending: 1, MaxActive: 1, ChallengeTTL: time.Minute, SessionTTL: time.Minute,
	}, clock, deny)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runtime.stop)
	binding := runtime.hostBinding(project)
	key := [32]byte{4, 5, 6}
	query := func(head relayHostAuthorityHead) (verifiedRelayHostObservation, error) {
		return queryRelayHostObservation(ctx, binding, head, key, clock,
			func(ctx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
				wire, err := runRelayManagerAuthorityFixture(t, ctx, executable, source, directory,
					map[string]any{"binding": binding, "phase": "observe", "request": request,
						"key": hex.EncodeToString(key[:]), "nowMs": now.UnixMilli()})
				return wire.relayHostObservationResponse, err
			})
	}
	managerTransition := func(phase string, initial, next relayHostAuthorityHead) relayManagerFixtureResponse {
		t.Helper()
		wire, err := runRelayManagerAuthorityFixture(t, ctx, executable, source, directory,
			map[string]any{"phase": phase, "binding": binding, "initial": initial, "next": next})
		if err != nil {
			t.Fatalf("Manager %s: %v", phase, err)
		}
		return wire
	}
	openAuthority := func(path string) relayAuthorityDatabase {
		t.Helper()
		store, err := openMembershipStore(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.db.Close() })
		return relayAuthorityDatabase{db: store.db, scope: scope, maxRows: 128}
	}
	withWriter := func(authority relayAuthorityDatabase, run func(*sql.Tx)) {
		t.Helper()
		tx, err := authority.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		run(tx)
	}
	inspect := func(authority relayAuthorityDatabase, wantHead relayHostAuthorityHead, wantGrants int) {
		t.Helper()
		withWriter(authority, func(tx *sql.Tx) {
			if got, err := authority.current(ctx, tx); err != nil || got != wantHead {
				t.Fatalf("Server head = %+v, %v; want %+v", got, err, wantHead)
			}
			var grants int
			if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM relay_admission_grants").Scan(&grants); err != nil || grants != wantGrants {
				t.Fatalf("grant count = %d, %v; want %d", grants, err, wantGrants)
			}
		})
	}

	authority := relayAuthorityDatabase{db: store.db, scope: scope, maxRows: 128}
	genesis := relayHostAuthorityHead{Revision: 1, Operation: strings.Repeat("4", 64)}
	withWriter(authority, func(tx *sql.Tx) {
		if err := relaypolicy.EnsureSchema(ctx, tx); err != nil {
			t.Fatal(err)
		}
		var err error
		genesis.Digest, err = authority.authorityDigest(ctx, tx)
		if err != nil || !genesis.valid() {
			t.Fatalf("compute exact SQLite genesis digest: %v", err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	})
	if state := managerTransition("provision", genesis, relayHostAuthorityHead{}); state.Committed != genesis || state.Pending != nil {
		t.Fatal("Manager did not provision exact Server genesis")
	}
	withWriter(authority, func(tx *sql.Tx) {
		if err := authority.installGenesis(ctx, tx, genesis); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	})
	inspect(authority, genesis, 0)
	backupPath := filepath.Join(directory, "before-grant.sqlite")
	if _, err := authority.db.ExecContext(ctx, "VACUUM INTO ?", backupPath); err != nil {
		t.Fatal(err)
	}

	grant := relaypolicy.GrantRequest{ID: "fixture-grant", ProfileID: strings.Repeat("5", 64),
		Source: relaypolicy.OperatorGrant, ExpiresAt: now.Add(time.Hour)}
	policy := relaypolicy.AdmissionPolicy{Capacity: relaypolicy.Capacity{TotalProfiles: 2},
		Grants: relaypolicy.GrantLimits{ActivePerProfile: 2, ActivePerIssuer: 2, StoredRecords: 4, MaxLifetime: time.Hour}}
	mutation := func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.IssueGrant(ctx, tx, now, policy, grant)
	}
	proposed, err := authority.plan(ctx, genesis, strings.Repeat("6", 64), mutation)
	if err != nil || proposed.Revision != 2 || proposed.Digest == genesis.Digest {
		t.Fatalf("plan did not derive a new digest from the real grant: %+v, %v", proposed, err)
	}
	inspect(authority, genesis, 0)
	if state := managerTransition("prepare", genesis, proposed); state.Committed != genesis || state.Pending == nil || *state.Pending != proposed {
		t.Fatal("Manager did not prepare the exact rolled-back proposal")
	}
	for _, head := range []relayHostAuthorityHead{genesis, proposed} {
		if _, err := query(head); !errors.Is(err, errRelayHostObservationDenied) {
			t.Fatalf("Manager authorized an observation during PREPARE: %v", err)
		}
	}
	otherMutation := func(ctx context.Context, tx *sql.Tx) error {
		changed := grant
		changed.ID = "different-fixture-grant"
		return relaypolicy.IssueGrant(ctx, tx, now, policy, changed)
	}
	if err := authority.commitPrepared(ctx, genesis, proposed, otherMutation); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("Server accepted a different mutation than Manager prepared: %v", err)
	}
	inspect(authority, genesis, 0)
	if err := authority.commitPrepared(ctx, genesis, proposed, mutation); err != nil {
		t.Fatal(err)
	}
	inspect(authority, proposed, 1)
	if _, err := query(proposed); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("local commit alone must not authorize while Manager remains pending: %v", err)
	}
	var current relayHostAuthorityHead
	withWriter(authority, func(tx *sql.Tx) {
		var err error
		current, err = authority.current(ctx, tx)
		if err != nil {
			t.Fatal(err)
		}
	})
	if state := managerTransition("finalize", genesis, current); state.Committed != proposed || state.Pending != nil {
		t.Fatal("Manager did not finalize the exact committed Server head")
	}
	if _, err := query(genesis); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("Manager accepted restored genesis after finalization: %v", err)
	}
	observation, err := query(current)
	if err != nil {
		t.Fatal(err)
	}
	withWriter(authority, func(tx *sql.Tx) {
		if err := authority.verifyHost(ctx, tx, runtime, project, observation); err != nil {
			t.Fatalf("CLEAN Manager proof did not verify in Server writer: %v", err)
		}
		var profile string
		if err := tx.QueryRowContext(ctx, "SELECT profile_id FROM relay_admission_grants WHERE grant_id=?", grant.ID).Scan(&profile); err != nil || profile != grant.ProfileID {
			t.Fatalf("verified writer does not contain the exact grant: %v", err)
		}
		if _, err := tx.ExecContext(ctx, "UPDATE relay_admission_grants SET expires_at_ms=expires_at_ms+1 WHERE grant_id=?", grant.ID); err != nil {
			t.Fatal(err)
		}
		if err := authority.verifyHost(ctx, tx, runtime, project, observation); !errors.Is(err, errRelayServerAuthorityMismatch) {
			t.Fatalf("tampered Server authority row retained permission under the same proof: %v", err)
		}
	})
	inspect(authority, proposed, 1)
	stale := openAuthority(backupPath)
	inspect(stale, genesis, 0)
	withWriter(stale, func(tx *sql.Tx) {
		if err := stale.verifyHost(ctx, tx, runtime, project, observation); !errors.Is(err, errRelayServerAuthorityMismatch) {
			t.Fatalf("fresh Manager proof authorized earlier SQLite backup: %v", err)
		}
	})
}

func TestRelayGenesisInstallsOnlyAfterRealManagerProvision(t *testing.T) {
	executable, source := relayManagerPython(t)
	directory := t.TempDir()
	fixture := newRelaySessionTestFixture(t)
	binding := fixture.runtime(t, nil).hostBinding("pawtalk-123456789abc")
	scope := fixture.scope
	authority := startupRelayAuthority(fixture.store, binding)
	operation := strings.Repeat("b", 64)
	ctx := t.Context()
	genesis, err := planRelayGenesis(ctx, scope, operation)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return fixture.now }
	secret := [32]byte{7, 8, 9}
	exchange := func(phase string) exchangeRelayHostObservation {
		return func(ctx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			found, err := runRelayManagerAuthorityFixture(t, ctx, executable, source, directory,
				map[string]any{"binding": binding, "phase": phase, "request": request,
					"key": hex.EncodeToString(secret[:]), "nowMs": fixture.now.UnixMilli()})
			if err == nil && found.Denied {
				err = errRelayHostObservationDenied
			}
			return found.relayHostObservationResponse, err
		}
	}
	initialize := func() error {
		return verifyOrInitializeRelayStartup(ctx, fixture.store, binding, operation, secret, clock, exchange("observe"), exchange("genesis"))
	}
	if err := initialize(); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("empty host must not authorize genesis: %v", err)
	}
	if exists, err := authority.hasRelayGenesis(ctx); err != nil || exists {
		t.Fatalf("denied initialization wrote a checkpoint: %v, %v", exists, err)
	}
	prepared, err := runRelayManagerAuthorityFixture(t, ctx, executable, source, directory,
		map[string]any{"binding": binding, "phase": "genesis-provision", "initial": genesis})
	if err != nil || prepared.Committed != genesis || prepared.Pending != nil {
		t.Fatalf("real Manager failed to install the initial checkpoint: %+v, %v", prepared, err)
	}
	if err := initialize(); err != nil {
		t.Fatalf("install genesis after host provisioning: %v", err)
	}
	if err := initialize(); err != nil {
		t.Fatalf("retry the confirmed genesis: %v", err)
	}
	expectRelayAuthorityCurrent(t, fixture, authority, genesis, nil)
	expectRelayAuthorityGrantCount(t, fixture, 0)

	restored := newRelaySessionTestFixture(t)
	if err := verifyOrInitializeRelayStartup(ctx, restored.store, binding, operation, secret,
		clock, exchange("observe"), exchange("genesis")); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("restoring an empty Server must not reissue the consumed permit: %v", err)
	}
	restoredAuthority := startupRelayAuthority(restored.store, binding)
	if exists, err := restoredAuthority.hasRelayGenesis(ctx); err != nil || exists {
		t.Fatalf("restored empty Server received authority: %v, %v", exists, err)
	}
}

func TestRelayGenerationResetCoordinatesRealManagerAfterLostFinalize(t *testing.T) {
	executable, source := relayManagerPython(t)
	directory := t.TempDir()
	fixture := newRelayRosterTestFixture(t)
	previous := fixture.scope
	oldAuthority := relayAuthorityDatabase{db: fixture.store.db, scope: previous, maxRows: 16}
	oldGenesis := testRelayAuthorityGenesis(t, fixture, oldAuthority)
	issueRelayRosterTestGrant(t, fixture, "old-relay-grant", fixture.claim.ProfileID)
	binding := fixture.runtime(t, nil).hostBinding("pawtalk-123456789abc")
	binding.Generation = strings.Repeat("e", 64)
	authority := startupRelayAuthority(fixture.store, binding)
	ctx := t.Context()
	target, err := planRelayGenesis(ctx, authority.scope, strings.Repeat("d", 64))
	if err != nil {
		t.Fatal(err)
	}
	staged, err := runRelayManagerAuthorityFixture(t, ctx, executable, source, directory,
		map[string]any{"binding": binding, "phase": "reset-stage", "initial": target, "previousHead": oldGenesis,
			"previous": map[string]string{"relayId": previous.RelayID, "generation": previous.GenerationID}})
	if err != nil || staged.Committed != oldGenesis {
		t.Fatalf("stage reset in independent Manager state: %+v, %v", staged, err)
	}
	clock := func() time.Time { return fixture.now }
	secret := [32]byte{4, 5, 6}
	dropped := errors.New("lost reset finalize response")
	var actions []string
	call := func(ctx context.Context, phase string, request any) (relayHostObservationResponse, error) {
		reply, err := runRelayManagerAuthorityFixture(t, ctx, executable, source, directory,
			map[string]any{"binding": binding, "phase": phase, "request": request,
				"key": hex.EncodeToString(secret[:]), "nowMs": fixture.now.UnixMilli()})
		if err == nil && reply.Denied {
			err = errRelayHostObservationDenied
		}
		return reply.relayHostObservationResponse, err
	}
	exchange := func(ctx context.Context, request relayHostResetRequest) (relayHostObservationResponse, error) {
		actions = append(actions, request.Action)
		reply, err := call(ctx, "reset", request)
		if request.Action != relayHostResetFinalize || err != nil {
			return reply, err
		}
		// The real Manager persists the new generation before this fixture
		// discards the signed response.
		return relayHostObservationResponse{}, dropped
	}
	observe := func(ctx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
		return call(ctx, "observe", request)
	}
	reset := func() error {
		return coordinateRelayGenerationReset(ctx, fixture.store, binding, previous, target, secret, clock, exchange, observe)
	}
	if err := reset(); !errors.Is(err, dropped) {
		t.Fatalf("expected loss after real Manager finalization, got %v", err)
	}
	expectRelayAuthorityCurrent(t, fixture, authority, target, nil)
	expectRelayAuthorityCurrent(t, fixture, oldAuthority, relayHostAuthorityHead{}, errRelayServerAuthorityMismatch)
	expectRelayAuthorityGrantCount(t, fixture, 0)
	if err := reset(); err != nil {
		t.Fatalf("reconcile completed reset through ordinary observation: %v", err)
	}
	if !slices.Equal(actions, []string{relayHostResetAuthorize, relayHostResetFinalize}) {
		t.Fatalf("reset retry repeated a host mutation: %v", actions)
	}
}
