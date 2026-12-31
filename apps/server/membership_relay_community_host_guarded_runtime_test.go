//go:build linux || windows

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

func TestCommunityDisclosureGuardedRuntimeBeginsAndClosesExactHead(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx := t.Context()
	store := fixture.runtime.store
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: fixture.runtime.serverID,
		CutoverDigest: fixture.runtime.cutoverDigest, RelayID: fixture.scope.RelayID,
		GenerationID: fixture.scope.GenerationID}
	head := relayCommunityAuthorityHead{Sequence: 1, OperationID: strings.Repeat("a", 64)}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureCommunityDisclosureHeadSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	head.AuthorityDigest, err = communityDisclosureAuthorityDigest(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO community_disclosure_authority
		(id,project,server_id,cutover_digest,relay_id,generation_id,sequence,operation_id,authority_digest,mutation_serial)
		VALUES(1,?,?,?,?,?,?,?,?,0)`, scope.Project, scope.ServerID, scope.CutoverDigest,
		scope.RelayID, scope.GenerationID, head.Sequence, head.OperationID, head.AuthorityDigest); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var secret [32]byte
	secret[0] = 9
	var actions []string
	client := communityDisclosureHostRuntimeClient{scope: scope, runtimeID: strings.Repeat("b", 32),
		secret: secret, clock: time.Now}
	client.exchange = func(_ context.Context, wire []byte) ([]byte, error) {
		var envelope struct {
			Request relayCommunityHostRequest `json:"request"`
		}
		if json.Unmarshal(wire, &envelope) != nil || envelope.Request.Scope != scope {
			return nil, errors.New("wrong Host scope")
		}
		request := envelope.Request
		if request.Action == "beginRuntime" && (request.Head == nil || *request.Head != head) ||
			request.Action == "endRuntime" && (request.Committed == nil || *request.Committed != head) {
			return nil, errors.New("wrong Community head")
		}
		mac, err := request.mac(secret, true)
		if err != nil {
			return nil, err
		}
		actions = append(actions, request.Action)
		return json.Marshal(relayCommunityHostResponse{Schema: 2, Action: request.Action,
			Nonce: request.Nonce, MAC: hex.EncodeToString(mac)})
	}
	closeGuard, err := openCommunityDisclosureGuard(ctx, store.db, scope, client)
	if err != nil {
		t.Fatal(err)
	}
	if err := closeGuard(ctx); err != nil {
		t.Fatal(err)
	}
	if err := closeGuard(ctx); err != nil {
		t.Fatal(err)
	}
	if strings.Join(actions, ",") != "beginRuntime,endRuntime" {
		t.Fatalf("unexpected Host lifecycle: %v", actions)
	}
	// The first Host response can disappear after its durable begin. The
	// Server must make one exact retry before quarantining this optional lane.
	previousExchange := client.exchange
	actions = nil
	dropped := false
	client.exchange = func(call context.Context, wire []byte) ([]byte, error) {
		var envelope struct {
			Request relayCommunityHostRequest `json:"request"`
		}
		if json.Unmarshal(wire, &envelope) != nil {
			return nil, errors.New("bad Host request")
		}
		reply, err := previousExchange(call, wire)
		if envelope.Request.Action == "beginRuntime" && !dropped {
			dropped = true
			return nil, errors.New("Host reply lost after commit")
		}
		return reply, err
	}
	reopened, err := openCommunityDisclosureGuard(ctx, store.db, scope, client)
	if err != nil {
		t.Fatalf("same-runtime begin retry failed: %v", err)
	}
	if err := reopened(ctx); err != nil {
		t.Fatal(err)
	}
	if strings.Join(actions, ",") != "beginRuntime,beginRuntime,endRuntime" {
		t.Fatalf("unexpected Host retry lifecycle: %v", actions)
	}
}

func TestCommunityDisclosureGuardedRuntimeNeedsGenesis(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	store := fixture.runtime.store
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: fixture.runtime.serverID,
		CutoverDigest: fixture.runtime.cutoverDigest, RelayID: fixture.scope.RelayID,
		GenerationID: fixture.scope.GenerationID}
	var called bool
	client := communityDisclosureHostRuntimeClient{scope: scope, runtimeID: strings.Repeat("b", 32),
		exchange: func(context.Context, []byte) ([]byte, error) {
			called = true
			return nil, errors.New("unexpected Host call")
		}}
	if _, err := openCommunityDisclosureGuard(t.Context(), store.db, scope, client); err == nil || called {
		t.Fatalf("missing genesis reached Host: err=%v called=%v", err, called)
	}
}

func TestCommunityDisclosureGenesisRegistersMainWriterBeforeHostActivation(t *testing.T) {
	for _, deny := range []bool{false, true} {
		t.Run(map[bool]string{false: "host-activates", true: "host-denies"}[deny], func(t *testing.T) {
			fixture := newProtectedRelayEnrollmentTestFixture(t)
			store := fixture.runtime.store
			scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: fixture.runtime.serverID,
				CutoverDigest: fixture.runtime.cutoverDigest, RelayID: fixture.scope.RelayID,
				GenerationID: fixture.scope.GenerationID}
			operationID := strings.Repeat("d", 64)
			var secret [32]byte
			secret[0] = 9
			var actions []string
			lostActivationReply := !deny
			client := communityDisclosureHostRuntimeClient{scope: scope, runtimeID: strings.Repeat("b", 32),
				secret: secret, clock: time.Now}
			client.exchange = func(_ context.Context, wire []byte) ([]byte, error) {
				var envelope struct {
					Request relayCommunityHostRequest `json:"request"`
				}
				if json.Unmarshal(wire, &envelope) != nil {
					return nil, errors.New("bad Host request")
				}
				request := envelope.Request
				if request.Action == "activate" {
					if request.Head == nil || request.Head.Sequence != 1 || request.Head.OperationID != operationID {
						return nil, errors.New("wrong activation head")
					}
					read, err := store.db.BeginTx(t.Context(), nil)
					if err != nil {
						return nil, err
					}
					defer read.Rollback()
					observed, err := readCommunityDisclosureHead(t.Context(), read, scope, true)
					if err != nil || observed != *request.Head {
						return nil, errors.New("unverified committed genesis")
					}
					if deny {
						return nil, errors.New("Host activation withheld")
					}
				}
				mac, err := request.mac(secret, true)
				if err != nil {
					return nil, err
				}
				actions = append(actions, request.Action)
				if request.Action == "activate" && lostActivationReply {
					lostActivationReply = false
					return nil, errors.New("Host activation reply lost after commit")
				}
				return json.Marshal(relayCommunityHostResponse{Schema: 2, Action: request.Action,
					Nonce: request.Nonce, MAC: hex.EncodeToString(mac)})
			}
			closeGuard, err := installCommunityDisclosureGenesisUnderGuard(t.Context(), store.db, scope, operationID, client)
			if deny {
				if err == nil || closeGuard != nil || len(actions) != 0 {
					t.Fatalf("denied Host activation published runtime: close=%v err=%v actions=%v", closeGuard != nil, err, actions)
				}
				if _, err := installCommunityDisclosureGenesisUnderGuard(t.Context(), store.db, scope, operationID, client); err == nil {
					t.Fatal("existing genesis was accepted again")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := closeGuard(t.Context()); err != nil {
				t.Fatal(err)
			}
			if strings.Join(actions, ",") != "activate,activate,endRuntime" {
				t.Fatalf("unexpected Host lifecycle: %v", actions)
			}
		})
	}
}

func TestCommunityDisclosureLaunchIntentReopensAfterRefresh(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	store := fixture.runtime.store
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: fixture.runtime.serverID,
		CutoverDigest: fixture.runtime.cutoverDigest, RelayID: fixture.scope.RelayID,
		GenerationID: fixture.scope.GenerationID}
	operationID := strings.Repeat("d", 64)
	var secret [32]byte
	secret[0] = 9
	var actions []string
	var committed relayCommunityAuthorityHead
	var activeRuntime string
	armed := true
	client := communityDisclosureHostRuntimeClient{scope: scope, runtimeID: strings.Repeat("b", 32),
		secret: secret, clock: time.Now}
	client.exchange = func(_ context.Context, wire []byte) ([]byte, error) {
		var envelope struct {
			Request relayCommunityHostRequest `json:"request"`
		}
		if json.Unmarshal(wire, &envelope) != nil || envelope.Request.Scope != scope {
			return nil, errors.New("wrong Host request")
		}
		request := envelope.Request
		actions = append(actions, request.Action)
		switch request.Action {
		case "activate":
			if !armed || request.Head == nil || request.Head.OperationID != operationID {
				return nil, errors.New("Host genesis not armed")
			}
			committed, activeRuntime, armed = *request.Head, request.RuntimeID, false
		case "beginRuntime":
			if armed || activeRuntime != "" || request.Head == nil || *request.Head != committed {
				return nil, errors.New("Host head or runtime changed")
			}
			activeRuntime = request.RuntimeID
		case "endRuntime":
			if activeRuntime != request.RuntimeID || request.Committed == nil || *request.Committed != committed {
				return nil, errors.New("Host runtime not current")
			}
			activeRuntime = ""
		default:
			return nil, errors.New("unexpected Host action")
		}
		mac, err := request.mac(secret, true)
		if err != nil {
			return nil, err
		}
		return json.Marshal(relayCommunityHostResponse{Schema: 2, Action: request.Action,
			Nonce: request.Nonce, MAC: hex.EncodeToString(mac)})
	}
	initial, err := openOrInstallCommunityDisclosureGuard(t.Context(), store.db, scope, operationID, client)
	if err != nil || initial == nil {
		t.Fatalf("initial Host activation: %v", err)
	}
	foreign := client
	foreign.runtimeID = strings.Repeat("c", 32)
	if _, err := openOrInstallCommunityDisclosureGuard(t.Context(), store.db, scope, operationID, foreign); err == nil {
		t.Fatal("foreign runtime opened while first guard active")
	}
	if err := initial(t.Context()); err != nil {
		t.Fatal(err)
	}
	refreshed, err := openOrInstallCommunityDisclosureGuard(t.Context(), store.db, scope, operationID, client)
	if err != nil || refreshed == nil {
		t.Fatalf("same-process owner refresh failed: %v", err)
	}
	if err := refreshed(t.Context()); err != nil {
		t.Fatal(err)
	}
	if strings.Join(actions, ",") != "activate,beginRuntime,beginRuntime,endRuntime,beginRuntime,endRuntime" {
		t.Fatalf("unexpected Host lifecycle: %v", actions)
	}
	// A restored valid old SQLite head cannot override a newer Host head.
	committed.Sequence++
	if _, err := openOrInstallCommunityDisclosureGuard(t.Context(), store.db, scope, operationID, client); err == nil {
		t.Fatal("old local head reopened against newer Host head")
	}
	if actions[len(actions)-1] != "beginRuntime" {
		t.Fatalf("stale intent attempted genesis instead of Host recheck: %v", actions)
	}
}

func TestCommunityDisclosurePartialSchemaCannotRetryGenesis(t *testing.T) {
	for _, name := range []string{"community_disclosure_partial", "COMMUNITY_DISCLOSURE_PARTIAL"} {
		t.Run(name, func(t *testing.T) {
			fixture := newProtectedRelayEnrollmentTestFixture(t)
			store := fixture.runtime.store
			scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: fixture.runtime.serverID,
				CutoverDigest: fixture.runtime.cutoverDigest, RelayID: fixture.scope.RelayID,
				GenerationID: fixture.scope.GenerationID}
			if _, err := store.db.ExecContext(t.Context(), `CREATE TABLE `+name+`(id INTEGER)`); err != nil {
				t.Fatal(err)
			}
			called := false
			client := communityDisclosureHostRuntimeClient{scope: scope, runtimeID: strings.Repeat("b", 32),
				exchange: func(context.Context, []byte) ([]byte, error) {
					called = true
					return nil, errors.New("unexpected Host request")
				}}
			if _, err := openOrInstallCommunityDisclosureGuard(t.Context(), store.db, scope, strings.Repeat("d", 64), client); err == nil || called ||
				!errors.Is(err, errCommunityDisclosureLaunchReopen) {
				t.Fatalf("partial schema attempted genesis: err=%v called=%v", err, called)
			}
			var count int
			if err := store.db.QueryRowContext(t.Context(), `SELECT count(*) FROM main.sqlite_schema WHERE name='community_disclosure_authority'`).Scan(&count); err != nil || count != 0 {
				t.Fatalf("partial schema was extended into a new head: count=%d err=%v", count, err)
			}
		})
	}
}

func TestCommunityDisclosureStaleLaunchIntentCannotRearmAfterRollback(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	store := fixture.runtime.store
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: fixture.runtime.serverID,
		CutoverDigest: fixture.runtime.cutoverDigest, RelayID: fixture.scope.RelayID,
		GenerationID: fixture.scope.GenerationID}
	var calls int
	var secret [32]byte
	secret[0] = 9
	client := communityDisclosureHostRuntimeClient{scope: scope, runtimeID: strings.Repeat("b", 32),
		secret: secret, clock: time.Now,
		exchange: func(context.Context, []byte) ([]byte, error) {
			calls++
			return nil, errors.New("Host activation intent was already consumed")
		}}
	if _, err := openOrInstallCommunityDisclosureGuard(t.Context(), store.db, scope, strings.Repeat("d", 64), client); err == nil || calls == 0 {
		t.Fatalf("stale intent activated disclosure: err=%v calls=%d", err, calls)
	}
	// The failed optional genesis must not block ordinary Community storage.
	if _, err := store.db.ExecContext(t.Context(), `CREATE TABLE community_after_disclosure_refusal(id INTEGER)`); err != nil {
		t.Fatalf("Community unavailable after refused Host activation: %v", err)
	}
}
