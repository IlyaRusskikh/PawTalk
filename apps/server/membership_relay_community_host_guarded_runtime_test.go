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
