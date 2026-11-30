package relaypolicy

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
)

func testRelayOperatorBinding() RelayOperatorBinding {
	return RelayOperatorBinding{
		Room:          FriendCodeScope{RelayID: strings.Repeat("1", 64), GenerationID: strings.Repeat("2", 64)},
		CutoverDigest: strings.Repeat("3", 64), OriginalProfileID: strings.Repeat("4", 64),
		EffectiveProfileID: strings.Repeat("5", 64), DeviceID: strings.Repeat("6", 64),
	}
}

func TestRelayOperatorScopesExactBindingAndCAS(t *testing.T) {
	db := newGrantTestDB(t)
	ctx := t.Context()
	binding := testRelayOperatorBinding()
	if err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		read := func(key RelayOperatorBinding, want RelayOperatorAssignment) {
			t.Helper()
			if assignment, err := ReadRelayOperator(ctx, tx, key); err != nil || assignment != want {
				t.Fatalf("read %+v = %+v, %v, want %+v", key, assignment, err, want)
			}
		}
		set := func(revision int64, scopes RelayOperatorScopes, want RelayOperatorAssignment, changed bool, wantErr error) {
			t.Helper()
			result, updated, err := SetRelayOperatorScopes(ctx, tx, binding, revision, scopes)
			if !errors.Is(err, wantErr) || result != want || updated != changed {
				t.Fatalf("set (%d, %d) = %+v, %t, %v, want %+v, %t, %v", revision, scopes, result, updated, err, want, changed, wantErr)
			}
		}
		read(binding, RelayOperatorAssignment{})
		if n, err := RetireRelayOperators(ctx, tx, binding.Room, binding.CutoverDigest, RelayOperatorRetirement{ProfileID: binding.EffectiveProfileID}); err != nil || n != 0 {
			t.Fatalf("retire on legacy schema = %d, %v", n, err)
		}
		if present, err := relayOperatorTableExists(ctx, tx); err != nil || present {
			t.Fatalf("legacy read or retirement changed schema: %t, %v", present, err)
		}
		if err := EnsureRelayOperatorSchema(ctx, tx); err != nil {
			return err
		}
		read(binding, RelayOperatorAssignment{})
		var validMask = RelayOperatorView | RelayOperatorUsersManage
		if validMask.Has(0) || validMask.Has(1<<6) || validMask.Has(RelayOperatorUsersView) || !validMask.Has(RelayOperatorUsersManage) {
			t.Fatal("operator scopes inherited an unassigned permission")
		}
		set(0, 1<<6, RelayOperatorAssignment{}, false, ErrRelayOperatorInvalid)
		set(0, 0, RelayOperatorAssignment{}, false, nil)
		first := RelayOperatorAssignment{Revision: 1, Scopes: validMask}
		set(0, validMask, first, true, nil)
		set(1, validMask, first, false, nil)
		read(binding, first)
		other := strings.Repeat("a", 64)
		for _, change := range []func(*RelayOperatorBinding){
			func(k *RelayOperatorBinding) { k.Room.RelayID = other },
			func(k *RelayOperatorBinding) { k.Room.GenerationID = other },
			func(k *RelayOperatorBinding) { k.CutoverDigest = other },
			func(k *RelayOperatorBinding) { k.OriginalProfileID = other },
			func(k *RelayOperatorBinding) { k.EffectiveProfileID = other },
			func(k *RelayOperatorBinding) { k.DeviceID = other },
		} {
			key := binding
			change(&key)
			read(key, RelayOperatorAssignment{})
		}
		set(0, 0, RelayOperatorAssignment{}, false, ErrRelayOperatorChanged)
		revoked := RelayOperatorAssignment{Revision: 2}
		set(1, 0, revoked, true, nil)
		read(binding, revoked)
		set(1, validMask, RelayOperatorAssignment{}, false, ErrRelayOperatorChanged)
		set(2, validMask, RelayOperatorAssignment{Revision: 3, Scopes: validMask}, true, nil)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRelayOperatorScopesRetirementIsTerminalAndScoped(t *testing.T) {
	db := newGrantTestDB(t)
	ctx := t.Context()
	binding := testRelayOperatorBinding()
	sibling := binding
	sibling.DeviceID = strings.Repeat("7", 64)
	otherCutover := binding
	otherCutover.CutoverDigest = strings.Repeat("8", 64)
	otherProfile := binding
	otherProfile.OriginalProfileID, otherProfile.EffectiveProfileID = strings.Repeat("9", 64), strings.Repeat("a", 64)
	if err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		if err := EnsureRelayOperatorSchema(ctx, tx); err != nil {
			return err
		}
		for _, key := range []RelayOperatorBinding{binding, sibling, otherCutover, otherProfile} {
			if _, changed, err := SetRelayOperatorScopes(ctx, tx, key, 0, RelayOperatorUsersView); err != nil || !changed {
				t.Fatalf("seed operator %+v = %t, %v", key, changed, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	retire := func(tx *sql.Tx, target RelayOperatorRetirement, want int64) {
		t.Helper()
		if n, err := RetireRelayOperators(ctx, tx, binding.Room, binding.CutoverDigest, target); err != nil || n != want {
			t.Fatalf("retire %+v = %d, %v, want %d", target, n, err, want)
		}
	}
	device := RelayOperatorRetirement{ProfileID: binding.OriginalProfileID, DeviceID: binding.DeviceID}
	rollback := errors.New("protected identity retirement rolled back")
	if err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		retire(tx, device, 1)
		return rollback
	}); !errors.Is(err, rollback) {
		t.Fatal(err)
	}
	if err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		retire(tx, device, 1)
		retire(tx, device, 0)
		if _, changed, err := SetRelayOperatorScopes(ctx, tx, binding, 2, RelayOperatorView); !errors.Is(err, ErrRelayOperatorRetired) || changed {
			t.Fatalf("retired binding was assignable: %t, %v", changed, err)
		}
		// A subsequent profile departure must also retire an ordinary revoked
		// assignment, which otherwise remains eligible for explicit reissue.
		if _, changed, err := SetRelayOperatorScopes(ctx, tx, sibling, 1, 0); err != nil || !changed {
			t.Fatalf("revoke sibling assignment: %t, %v", changed, err)
		}
		retire(tx, RelayOperatorRetirement{ProfileID: binding.EffectiveProfileID}, 1)
		for key, want := range map[RelayOperatorBinding]RelayOperatorAssignment{
			binding: {Revision: 2, Retired: true}, sibling: {Revision: 3, Retired: true},
			otherCutover: {Revision: 1, Scopes: RelayOperatorUsersView}, otherProfile: {Revision: 1, Scopes: RelayOperatorUsersView},
		} {
			if actual, err := ReadRelayOperator(ctx, tx, key); err != nil || actual != want {
				t.Fatalf("retirement for %+v = %+v, %v, want %+v", key, actual, err, want)
			}
		}
		if _, err := RetireRelayOperators(ctx, tx, binding.Room, binding.CutoverDigest, RelayOperatorRetirement{}); !errors.Is(err, ErrRelayOperatorInvalid) {
			t.Fatalf("unscoped retirement = %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
