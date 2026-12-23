package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayDenyPolicyTestHost struct{ exchange exchangeRelayDenyPolicy }

func (host relayDenyPolicyTestHost) exchangeDenyPolicy(ctx context.Context, wire []byte) ([]byte, error) {
	return host.exchange(ctx, wire)
}
func (relayDenyPolicyTestHost) observe(context.Context, relayHostObservationRequest) (relayHostObservationResponse, error) {
	return relayHostObservationResponse{}, errRelayDenyPolicyWire
}
func (relayDenyPolicyTestHost) genesis(context.Context, relayHostObservationRequest) (relayHostObservationResponse, error) {
	return relayHostObservationResponse{}, errRelayDenyPolicyWire
}
func (relayDenyPolicyTestHost) transition(context.Context, relayHostTransitionRequest) (relayHostObservationResponse, error) {
	return relayHostObservationResponse{}, errRelayDenyPolicyWire
}

func TestRelayDenyPolicyGateBindsBanToProtectedHead(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 16}
	tx := fixture.tx(t)
	if err := relaypolicy.EnsureProfileBanSchema(t.Context(), tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	head := testRelayAuthorityGenesis(t, fixture, authority)
	_, policyDigest, err := func() ([]relayDenyPolicyRow, string, error) {
		tx := fixture.tx(t)
		defer tx.Rollback()
		return readRelayDenyPolicyRows(t.Context(), tx, 16)
	}()
	if err != nil {
		t.Fatal(err)
	}
	secret := [32]byte{4, 5}
	var actions []string
	delayFinalize := false
	exchange := func(_ context.Context, wire []byte) ([]byte, error) {
		var envelope struct {
			Operation string          `json:"operation"`
			Request   json.RawMessage `json:"request"`
		}
		if json.Unmarshal(wire, &envelope) != nil {
			return nil, errRelayDenyPolicyWire
		}
		switch envelope.Operation {
		case relayDenyPolicyDiscovery:
			var request struct {
				relayDenyPolicyRequest
				Head relayHostAuthorityHead `json:"head"`
			}
			if json.Unmarshal(envelope.Request, &request) != nil || request.Head != head {
				return nil, errRelayDenyPolicyWire
			}
			fields := appendRelayDenyHead(request.relayDenyPolicyRequest.fields(), head)
			mac, err := relayDenyPolicyMAC(secret, envelope.Operation, "response",
				append(fields, "available", policyDigest))
			if err != nil {
				return nil, err
			}
			return json.Marshal(map[string]any{"version": 1, "status": "available",
				"policyDigest": policyDigest, "mac": hex.EncodeToString(mac)})
		case relayDenyPolicyTransition:
			var request relayDenyPolicyTransitionRequest
			if json.Unmarshal(envelope.Request, &request) != nil || request.Predecessor != head {
				return nil, errRelayDenyPolicyWire
			}
			fields := append(request.relayDenyPolicyRequest.fields(), request.PolicyDigest, request.Action)
			fields = appendRelayDenyHead(fields, request.Predecessor)
			fields = appendRelayDenyHead(fields, request.Successor)
			changeFields, err := request.Change.fields()
			if err != nil {
				return nil, err
			}
			fields = append(fields, changeFields...)
			status := "prepared"
			if request.Action == relayHostFinalize {
				if delayFinalize {
					time.Sleep(700 * time.Millisecond)
				}
				status = "finalized"
				head, policyDigest = request.Successor, request.PolicyDigest
			}
			actions = append(actions, request.Action)
			mac, err := relayDenyPolicyMAC(secret, envelope.Operation, "response", append(fields, status))
			if err != nil {
				return nil, err
			}
			return json.Marshal(map[string]any{"version": 1, "status": status, "mac": hex.EncodeToString(mac)})
		default:
			return nil, errRelayDenyPolicyWire
		}
	}
	gate := relayAuthorityGate{authority: authority, runtime: fixture.runtime(t, nil),
		project: "pawtalk-012345abcdef", secret: secret, clock: func() time.Time { return fixture.now },
		transition: func(context.Context, relayHostTransitionRequest) (relayHostObservationResponse, error) {
			t.Fatal("v3 used legacy transition")
			return relayHostObservationResponse{}, errRelayDenyPolicyWire
		},
		observe: func(context.Context, relayHostObservationRequest) (relayHostObservationResponse, error) {
			t.Fatal("v3 used legacy observation")
			return relayHostObservationResponse{}, errors.New("legacy observation")
		}}
	qualified, err := qualifyRelayDenyPolicyStartup(t.Context(), &gate, relayDenyPolicyTestHost{exchange}, "")
	if err != nil || !qualified || gate.denyPolicy == nil {
		t.Fatalf("signed v3 startup capability rejected: %v %v", qualified, err)
	}
	requestCtx, cancelRequest := context.WithCancel(t.Context())
	held, observation, release, err := gate.holdCurrent(requestCtx)
	if err != nil {
		t.Fatal(err)
	}
	// The transport drops the request while Host PREPARE is in flight. Once
	// planning has succeeded, the exact bounded mutation must finish under
	// its original proof instead of quarantining an otherwise healthy Relay.
	initialExchange := gate.denyPolicy
	cancelAtPrepare := true
	gate.denyPolicy = func(ctx context.Context, wire []byte) ([]byte, error) {
		if cancelAtPrepare {
			cancelAtPrepare = false
			cancelRequest()
		}
		return initialExchange(ctx, wire)
	}
	profile := strings.Repeat("d", 64)
	change := &relayDenyPolicyChange{ProfileID: profile, Banned: true, ChangedAtMS: fixture.now.UnixMilli()}
	_, err = gate.changeObservedWithDeny(held, observation, strings.Repeat("e", 64),
		func(ctx context.Context, tx *sql.Tx) error {
			_, _, err := relaypolicy.SetProfileBan(ctx, tx, fixture.now, profile, 0, true)
			return err
		}, change)
	release()
	gate.denyPolicy = initialExchange
	if err != nil || !errors.Is(requestCtx.Err(), context.Canceled) || cancelAtPrepare ||
		gate.runtime.authorityUncertain || len(actions) != 2 ||
		actions[0] != relayHostPrepare || actions[1] != relayHostFinalize {
		t.Fatalf("v3 moderation transition failed: %v %v", actions, err)
	}
	verified, _, err := gate.observeCurrent(t.Context())
	if err != nil || verified != head || gate.runtime.authorityUncertain {
		t.Fatalf("v3 current head unavailable after finalize: %+v %v", verified, err)
	}
	currentExchange := gate.denyPolicy
	gate.denyPolicy = func(context.Context, []byte) ([]byte, error) {
		return nil, errRelayDenyPolicyTransport
	}
	_, _, err = gate.observeCurrent(t.Context())
	if !errors.Is(err, errRelayDenyPolicyWire) || !errors.Is(err, errRelayDenyPolicyTransport) {
		t.Fatalf("a temporary transport loss lost its closed-only classification: %v", err)
	}
	gate.denyPolicy = currentExchange
	check := fixture.tx(t)
	defer check.Rollback()
	ban, err := relaypolicy.ReadProfileBan(t.Context(), check, profile)
	if err != nil || !ban.Banned || ban.Revision != 1 {
		t.Fatalf("moderation did not commit: %+v %v", ban, err)
	}
	if err := check.Rollback(); err != nil {
		t.Fatal(err)
	}
	unchanged, err := gate.setRelayProfileBan(t.Context(), fixture.scope, strings.Repeat("f", 64),
		profile, 1, true)
	if err != nil || unchanged != ban || len(actions) != 2 {
		t.Fatalf("repeated moderation changed authority: %+v %v actions=%v", unchanged, err, actions)
	}
	// An installed mutation can finish SQLite commit close to the first
	// observation's deadline. Settlement must use a fresh successor proof,
	// while the exact PREPARE and commit remain governed by the old proof.
	held, observation, release, err = gate.holdCurrent(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	observation.deadline = time.Now().Add(500 * time.Millisecond)
	commitContext, cancel := context.WithDeadline(held, observation.deadline)
	delayFinalize = true
	change = &relayDenyPolicyChange{ProfileID: profile, ExpectedRevision: 1,
		Banned: false, ChangedAtMS: fixture.now.UnixMilli()}
	_, err = gate.changeObservedWithSettlement(commitContext, held, observation, strings.Repeat("a", 64),
		func(ctx context.Context, tx *sql.Tx) error {
			_, _, err := relaypolicy.SetProfileBan(ctx, tx, fixture.now, profile, 1, false)
			return err
		}, change)
	cancel()
	release()
	if err != nil || !errors.Is(commitContext.Err(), context.DeadlineExceeded) || gate.runtime.authorityUncertain ||
		len(actions) != 4 || actions[2] != relayHostPrepare || actions[3] != relayHostFinalize {
		t.Fatalf("fresh successor proof did not settle committed mutation: err=%v commit=%v actions=%v", err, commitContext.Err(), actions)
	}
	if _, err := fixture.store.db.ExecContext(t.Context(),
		`UPDATE relay_admission_profile_bans SET banned=1 WHERE profile_id=?`, profile); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gate.observeCurrent(t.Context()); err == nil {
		t.Fatal("tampered SQL moderation state retained v3 authority")
	}
}
