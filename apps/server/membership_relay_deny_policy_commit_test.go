package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayDenyPolicyQualifiedStoppedWorkerIssuesSeedsAndFinalizes(t *testing.T) {
	for _, scenario := range []struct {
		name        string
		initial     string
		workerError bool
		hostDenies  bool
		seeded      bool
		hostHead    bool
		finalized   bool
	}{
		{name: "commit", initial: "ready", seeded: true, hostHead: true, finalized: true},
		{name: "drop-final", initial: "ready", workerError: true, seeded: true, hostHead: true, finalized: true},
		{name: "bad-commit-mac", initial: "ready", workerError: true, hostDenies: true},
		{name: "bool-commit-head", initial: "ready", workerError: true, hostDenies: true},
		{name: "bad-seeded", initial: "ready", workerError: true, hostDenies: true, seeded: true},
		{name: "fail-policy-publish", initial: "ready", workerError: true, hostDenies: true, seeded: true, hostHead: true},
		{name: "repeat-issued", initial: "issued", workerError: true, hostDenies: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			plan := testRelayDenyPolicyPlan()
			room := newRelayResetTestFixture(t, newRelayRosterTestFixture(t, plan.Previous))
			community := bootstrapTestServer(t, room.store, newTestMemberSigner(1))
			plan.PreviousHead = room.seedOldAuthority(t, community.Access.ProfileID)
			target := room.successor
			target.scope = relaypolicy.FriendCodeScope{RelayID: plan.Binding.RelayID, GenerationID: plan.Binding.Generation}
			encoded, digest := testRelayDenyPolicyRows(t, 19)
			plan.PolicyDigest = digest
			rows := make([]relayDenyPolicyRow, 0, len(encoded))
			for i := 1; i <= len(encoded); i++ {
				rows = append(rows, relayDenyPolicyRow{ProfileID: fmt.Sprintf("%064x", i),
					Banned: i%2 == 0, Revision: int64(i), ChangedAtMS: int64(1000 + i)})
			}
			head, err := planRelayDenyPolicyGenesis(t.Context(), target.scope, plan.Head.Operation, digest, rows)
			if err != nil {
				t.Fatal(err)
			}
			plan.Head = head
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			secret := [32]byte{4, 5}
			wire, config, root, wait := startManagerDenyPolicyResetWorker(t, ctx, plan, secret, encoded, scenario.initial, scenario.name)
			err = wire.commitDenyPolicyReset(ctx, target, config, plan, secret, nil, time.Now)
			hostErr := wait()
			if (err != nil) != scenario.workerError {
				t.Fatalf("unexpected Go commit result: %v", err)
			}
			if scenario.hostDenies && !errors.Is(hostErr, errManagerDenyPolicyWorkerDenied) || !scenario.hostDenies && hostErr != nil {
				t.Fatalf("unexpected Manager result: %v", hostErr)
			}
			proveStoppedDenyPolicyCommitState(t, root, plan, scenario.hostHead, scenario.finalized)
			tx := room.tx(t)
			defer tx.Rollback()
			current := room.previous
			want := plan.PreviousHead
			if scenario.seeded {
				current, want = target, plan.Head
				ban, err := relaypolicy.ReadProfileBan(t.Context(), tx, rows[1].ProfileID)
				if err != nil || ban != (relaypolicy.ProfileBan{Banned: true, Revision: 2}) {
					t.Fatalf("qualified actual SQL seed was lost: %#v, %v", ban, err)
				}
			}
			if head, err := current.current(t.Context(), tx); err != nil || head != want {
				t.Fatalf("unexpected SQLite checkpoint: %#v, %v", head, err)
			}
			member, err := room.store.sessionIdentity(t.Context(), tx, community.Token)
			if err != nil || member.ProfileID != community.Access.ProfileID || member.SessionID != community.Access.SessionID {
				t.Fatalf("the existing Community session changed: %v", err)
			}
		})
	}
}

func proveStoppedDenyPolicyCommitState(t *testing.T, root string, plan relayDenyPolicyResetPlan, hostHead, finalized bool) {
	t.Helper()
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	var floor struct {
		Authority struct {
			RelayID     string                 `json:"relayId"`
			Generation  string                 `json:"generation"`
			Committed   relayHostAuthorityHead `json:"committed"`
			Pending     json.RawMessage        `json:"pending"`
			Quarantined bool                   `json:"quarantined"`
			Reset       struct {
				Phase string `json:"phase"`
			} `json:"reset"`
		} `json:"authority"`
	}
	raw, err := os.ReadFile(filepath.Join(control, "relay-recovery-floor.json"))
	if err != nil || json.Unmarshal(raw, &floor) != nil {
		t.Fatalf("invalid Manager floor after stopped reset: %v", err)
	}
	var projection struct {
		State struct {
			Generation string                 `json:"generation"`
			Head       relayHostAuthorityHead `json:"head"`
			Pending    json.RawMessage        `json:"pending"`
		} `json:"state"`
	}
	raw, err = os.ReadFile(filepath.Join(control, "relay-deny-policy-v1.json"))
	if err != nil || json.Unmarshal(raw, &projection) != nil {
		t.Fatalf("invalid Manager projection after stopped reset: %v", err)
	}
	if floor.Authority.RelayID != plan.Binding.RelayID || string(floor.Authority.Pending) != "null" {
		t.Fatal("Host Anchor did not preserve the exact stable Relay identity")
	}
	if hostHead {
		if floor.Authority.Quarantined || floor.Authority.Reset.Phase != "" ||
			floor.Authority.Generation != plan.Binding.Generation || floor.Authority.Committed != plan.Head {
			t.Fatal("verified SQL genesis did not finalize the exact Host Anchor")
		}
	} else if !floor.Authority.Quarantined || floor.Authority.Reset.Phase != "issued" ||
		floor.Authority.Generation != plan.Previous.GenerationID || floor.Authority.Committed != plan.PreviousHead {
		t.Fatal("interrupted reset was not retained closed at the exact Host Anchor")
	}
	if finalized {
		if projection.State.Generation != plan.Binding.Generation || projection.State.Head != plan.Head ||
			string(projection.State.Pending) != "null" {
			t.Fatal("verified SQL genesis did not finalize the exact Host policy")
		}
	} else if projection.State.Generation != plan.Previous.GenerationID || projection.State.Head != plan.PreviousHead ||
		!strings.Contains(string(projection.State.Pending), plan.PolicyDigest) {
		t.Fatal("interrupted reset did not retain the exact staged policy")
	}
}
