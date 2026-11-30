//go:build linux || windows

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayGrantInventoryBindsLivePageToExactHostRuntimeAndDeadline(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx, gate := t.Context(), fixture.gate
	issued := fixture.clock
	short := issued.Add(15 * time.Second)
	policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
	profile := strings.Repeat("a", 128)
	ids := make([]string, 0, relayGrantInventoryPageSize+3)
	for i := 0; i < cap(ids); i++ {
		ids = append(ids, strings.Repeat("x", 126)+fmt.Sprintf("%02d", i))
	}
	if _, err := gate.change(ctx, strings.Repeat("1", 64), func(ctx context.Context, tx *sql.Tx) error {
		for i, id := range ids {
			expires := issued.Add(time.Hour)
			if i == len(ids)-1 {
				expires = short
			}
			if err := relaypolicy.IssueGrant(ctx, tx, issued, policy, relaypolicy.GrantRequest{
				ID: id, ProfileID: profile, Source: relaypolicy.OperatorGrant, ExpiresAt: expires}); err != nil {
				return err
			}
		}
		return relaypolicy.Revoke(ctx, tx, issued, relaypolicy.Revocation{GrantID: ids[1]})
	}); err != nil {
		t.Fatal(err)
	}
	read := func(cursor string) (relayGrantInventoryPage, error) {
		t.Helper()
		var result relayGrantInventoryPage
		err := collectRelayGrantInventory(ctx, gate, cursor, func(_ context.Context, observation verifiedRelayHostObservation, page relayGrantInventoryPage) error {
			if observation.head != fixture.host.confirmed {
				t.Fatal("page escaped the exact current Host head")
			}
			result = page
			return nil
		})
		return result, err
	}
	first, err := read("")
	if err != nil || len(first.Entries) != relayGrantInventoryPageSize || first.Next == "" {
		t.Fatalf("unexpected first exact page: %d, continuation=%t, %v", len(first.Entries), first.Next != "", err)
	}
	for i, entry := range first.Entries {
		index := i
		if i > 0 {
			index++ // The revoked independent grant never participates.
		}
		if entry.ProfileID != profile || entry.GrantID != ids[index] || entry.Source != relaypolicy.OperatorGrant || entry.IssuedMS != issued.UnixMilli() {
			t.Fatalf("unexpected sorted live entry at index %d: %+v", i, entry)
		}
	}
	if raw, err := json.Marshal(first); err != nil || len(raw)+104 > relayRuntimeStatusLimit || len(first.Next) > relayGrantInventoryCursorLimit ||
		strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "credential") {
		t.Fatal("the worst-case page exceeded the private reply or widened its field set", err)
	}
	fixture.clock = fixture.clock.Add(time.Second)
	next, err := read(first.Next)
	if err != nil || len(next.Entries) != 2 || next.Entries[1].GrantID != ids[len(ids)-1] || next.Next != "" ||
		next.ObservedAtMS != first.ObservedAtMS || fixture.transitions != 2 {
		t.Fatalf("continuation did not use the exact fixed read-only snapshot: %+v, %v", next, err)
	}
	if _, err := read("!" + first.Next); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("modified cursor returned inventory: %v", err)
	}
	foreign := gate.runtime.hostBinding(gate.project)
	foreign.RuntimeID = strings.Repeat("e", 32)
	cursorBytes, err := b64.DecodeString(first.Next)
	if err != nil {
		t.Fatal(err)
	}
	foreignMAC, err := relayGrantInventoryCursorMAC(gate.secret, foreign, fixture.host.confirmed, cursorBytes[:len(cursorBytes)-32])
	if err != nil {
		t.Fatal(err)
	}
	copy(cursorBytes[len(cursorBytes)-32:], foreignMAC)
	if _, err := read(b64.EncodeToString(cursorBytes)); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("a cursor signed for another runtime returned inventory: %v", err)
	}
	changed := fixture.clock
	if _, err := gate.change(ctx, strings.Repeat("2", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.Revoke(ctx, tx, changed, relaypolicy.Revocation{GrantID: ids[2]})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := read(first.Next); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("a different Host head accepted an old continuation: %v", err)
	}
	current, err := read("")
	if err != nil || current.Next == "" {
		t.Fatalf("expected a current cursor before the short grant expires: %v", err)
	}
	fixture.clock = short
	if _, err := read(current.Next); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("an expired live grant boundary did not end the cursor: %v", err)
	}
	latest, err := read("")
	if err != nil || len(latest.Entries) != relayGrantInventoryPageSize || latest.Next != "" {
		t.Fatalf("fresh inventory did not remove the expired and revoked grants: %+v, %v", latest, err)
	}
	fence := gate.runtime.store.relayEffectFence()
	fence.Lock()
	_, err = read("")
	fence.Unlock()
	if !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("inventory competed with an existing Relay activity: %v", err)
	}
	confirmed := fixture.host.confirmed
	fixture.host.confirmed.Digest = strings.Repeat("7", 64)
	if _, err := read(""); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("unverified host authority yielded an inventory: %v", err)
	}
	fixture.host.confirmed = confirmed
	policy.Grants.MaxLifetime = time.Duration(1<<63 - 1)
	changed = fixture.clock
	if _, err := gate.change(ctx, strings.Repeat("3", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.IssueGrant(ctx, tx, changed, policy, relaypolicy.GrantRequest{ID: "extreme-expiry", ProfileID: profile,
			Source: relaypolicy.OperatorGrant, ExpiresAt: time.UnixMilli(relayHostSafeInteger + 1)})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := read(""); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("unrepresentable client timestamp received an inventory: %v", err)
	}
}
