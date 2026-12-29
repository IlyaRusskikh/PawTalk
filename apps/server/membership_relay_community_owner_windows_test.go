//go:build windows

package main

import (
	"strings"
	"testing"
)

func TestWindowsCommunityDisclosureOwnerScopeRequiresProtectedInstalledProjection(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	store := fixture.runtime.store
	binding := relayHostBinding{Project: "pawtalk-012345abcdef", RelayID: fixture.scope.RelayID,
		Generation: fixture.scope.GenerationID, RuntimeID: strings.Repeat("a", 32)}
	read := func(candidate relayHostBinding, allowed bool) {
		t.Helper()
		tx, err := store.db.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		scope, err := windowsCommunityDisclosureInstalledScope(t.Context(), tx, candidate)
		if !allowed && err == nil {
			t.Fatal("foreign or malformed installed projection authorized")
		}
		if allowed && (err != nil || scope.Project != candidate.Project ||
			scope.ServerID != fixture.runtime.serverID ||
			scope.CutoverDigest != fixture.runtime.cutoverDigest ||
			scope.RelayID != fixture.scope.RelayID || scope.GenerationID != fixture.scope.GenerationID) {
			t.Fatalf("installed projection rejected or mismatched: %+v %v", scope, err)
		}
	}
	read(binding, true)
	other := binding
	other.Generation = strings.Repeat("d", 64)
	read(other, false)
	other = binding
	other.RuntimeID = ""
	read(other, false)
	other = binding
	other.RelayID = strings.Repeat("c", 64)
	read(other, false)
}
