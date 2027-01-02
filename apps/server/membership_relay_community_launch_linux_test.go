package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCommunityDisclosureLaunchPlanRequiresExactHostBinding(t *testing.T) {
	binding := relayHostBinding{Project: "pawtalk-123456789abc", RelayID: strings.Repeat("1", 64),
		Generation: strings.Repeat("2", 64), RuntimeID: strings.Repeat("3", 32)}
	plan := communityDisclosureLaunchPlan{Scope: relayCommunityAuthorityScope{Project: binding.Project,
		ServerID: strings.Repeat("4", 32), CutoverDigest: strings.Repeat("5", 64),
		RelayID: binding.RelayID, GenerationID: binding.Generation}}
	op := strings.Repeat("6", 64)
	plan.OperationID = &op
	valid, _ := json.Marshal(plan)
	issuer := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	migration := strings.Repeat("e", 64)
	migrating, _ := json.Marshal(communityDisclosureLaunchPlan{Scope: plan.Scope,
		MigrationOperationID: &migration, IssuerPublicKey: issuer})
	for _, candidate := range []struct {
		name string
		wire string
		want bool
	}{
		{"armed", string(valid), true},
		{"operator migration", string(migrating), true},
		{"migration with genesis", strings.Replace(string(migrating), `"migrationOperationId":`, `"operationId":"`+op+`","migrationOperationId":`, 1), false},
		{"bad issuer", strings.Replace(string(migrating), issuer, "bad", 1), false},
		{"active", strings.Replace(string(valid), `"`+op+`"`, `null`, 1), true},
		{"duplicate", strings.Replace(string(valid), `"operationId":`, `"operationId":null,"operationId":`, 1), false},
		{"other generation", strings.Replace(string(valid), binding.Generation, strings.Repeat("7", 64), 1), false},
		{"other operation", strings.Replace(string(valid), op, "BAD", 1), false},
		{"unknown field", strings.Replace(string(valid), `"scope":`, `"extra":true,"scope":`, 1), false},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			t.Setenv(communityDisclosureLaunchPlanEnv, candidate.wire)
			parsed, present, err := configuredCommunityDisclosureLaunchPlan(binding)
			if !present || (err == nil) != candidate.want || candidate.want && parsed.Scope != plan.Scope {
				t.Fatalf("plan parsed=%+v present=%v err=%v", parsed, present, err)
			}
		})
	}
}

func TestLinuxCapacityDisclosureOwnerKeepsOrdinaryRelayWithoutExactPlan(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	binding := relayHostBinding{Project: "pawtalk-123456789abc", RelayID: fixture.scope.RelayID,
		Generation: fixture.scope.GenerationID, RuntimeID: strings.Repeat("3", 32)}
	for _, candidate := range []struct {
		name string
		wire string
	}{
		{name: "missing"},
		{name: "wrong generation", wire: `{"scope":{"project":"pawtalk-123456789abc","serverId":"` +
			fixture.runtime.serverID + `","cutoverDigest":"` + fixture.runtime.cutoverDigest +
			`","relayId":"` + fixture.scope.RelayID + `","generationId":"` + strings.Repeat("7", 64) + `"}}`},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			t.Setenv(communityDisclosureLaunchPlanEnv, candidate.wire)
			var serving atomic.Bool
			serving.Store(true)
			probe := &communityDisclosureGuardProbe{live: serving.Load}
			handler := &relayMailboxHTTPHandler{}
			released := false
			calledHost := false
			got, release, err := attachLinuxCommunityDisclosure(t.Context(), fixture.runtime.store,
				binding, [32]byte{}, func(context.Context, []byte) ([]byte, error) {
					calledHost = true
					return nil, nil
				}, handler, func() { released = true }, &serving, probe)
			if err != nil || got != handler || release == nil || calledHost ||
				got.mailbox.communityDisclosureProbe != probe {
				t.Fatalf("optional disclosure changed ordinary owner: handler=%p err=%v host=%v", got, err, calledHost)
			}
			release()
			if !released || serving.Load() {
				t.Fatal("ordinary owner release did not close the disclosure probe")
			}
		})
	}
}
