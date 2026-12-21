//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayHostOperatorConfirmsCurrentDeviceAndAssignmentRevision(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	gate, host := fixture.gate, fixture.host
	ctx := t.Context()
	device := publicKeyID(fixture.communityKey.device.Public().(ed25519.PublicKey))
	binding := gate.runtime.hostBinding(gate.project)
	samePeer := func() bool { return true }
	show := testRelayHostOperatorCommand(t, binding, host.confirmed, gate.secret, false, 0, 0, strings.Repeat("1", 64), device, "")
	if _, _, err := collectRelayHostOperatorReply(ctx, gate, show, samePeer); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("unqualified owner answered the operator offer: %v", err)
	}
	gate.operatorAccess = &relaypolicy.AdmissionPolicy{}
	assertDeviceAuthority := func(bearer string, allowed bool) {
		t.Helper()
		if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
			_, _, err := gate.RequireRelayOperator(ctx, tx, bearer, relaypolicy.RelayOperatorUsersManage)
			if (err == nil) != allowed {
				t.Errorf("unexpected explicit operator authority: %v", err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	assertDeviceAuthority(fixture.member.Token, false)
	apply := func(command []byte) relayHostOperatorResult {
		t.Helper()
		head, frame, err := collectRelayHostOperatorReply(ctx, gate, command, samePeer)
		var result relayHostOperatorResult
		if err != nil || len(frame) <= 32 || json.Unmarshal(frame[32:], &result) != nil ||
			head != host.confirmed || result.DeviceID != device || result.Revision != head.Revision {
			t.Fatalf("operator offer did not attest its exact current Host head: %s (%v)", frame, err)
		}
		digest := sha256.Sum256(frame[32:])
		mac, err := relayHostMAC(gate.secret, relayOperatorReplyDomain, binding.Project, binding.RelayID, binding.Generation, binding.RuntimeID,
			strconv.FormatInt(head.Revision, 10), head.Operation, head.Digest, hex.EncodeToString(command), hex.EncodeToString(digest[:]))
		if err != nil || !hmac.Equal(mac, frame[:32]) {
			t.Fatal("operator reply did not authenticate the command")
		}
		return result
	}
	initial := apply(show)
	if initial.Binding == "" || initial.Scopes != 0 || initial.AssignmentRevision != 0 || initial.Changed || fixture.transitions != 0 {
		t.Fatalf("owner or read inherited an operator assignment: %+v", initial)
	}
	mask := relaypolicy.RelayOperatorView | relaypolicy.RelayOperatorUsersView | relaypolicy.RelayOperatorUsersManage |
		relaypolicy.RelayOperatorInvitesManage | relaypolicy.RelayOperatorPolicyManage | relaypolicy.RelayOperatorAuditView
	set := testRelayHostOperatorCommand(t, binding, host.confirmed, gate.secret, true, mask, 0, strings.Repeat("2", 64), device, initial.Binding)
	corrupt := bytes.Clone(set)
	corrupt[len(corrupt)-1] ^= 0x80
	if _, _, err := collectRelayHostOperatorReply(ctx, gate, corrupt, samePeer); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("bad MAC reached operator mutation: %v", err)
	}
	if _, _, err := collectRelayHostOperatorReply(ctx, gate, set, func() bool { return false }); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("wrong local peer reached operator mutation: %v", err)
	}
	wrong := testRelayHostOperatorCommand(t, binding, host.confirmed, gate.secret, true, mask, 0, strings.Repeat("2", 64), device, strings.Repeat("f", 64))
	if _, _, err := collectRelayHostOperatorReply(ctx, gate, wrong, samePeer); !errors.Is(err, errRelayHostObservationDenied) || fixture.transitions != 0 {
		t.Fatalf("wrong device binding acquired operator permissions: %v", err)
	}
	if result := apply(set); result.AssignmentRevision != 1 || result.Scopes != mask || !result.Changed || fixture.transitions != 2 {
		t.Fatalf("did not issue all six exact scopes once: %+v", result)
	}
	readAfterSet := testRelayHostOperatorCommand(t, binding, host.confirmed, gate.secret, false, 0, 0,
		strings.Repeat("5", 64), device, "")
	if result := apply(readAfterSet); result.AssignmentRevision != 1 || result.Scopes != mask || result.Changed {
		t.Fatalf("fresh read did not see the committed assignment: %+v", result)
	}
	assertDeviceAuthority(fixture.openCommunitySession().Token, true)
	if _, _, err := collectRelayHostOperatorReply(ctx, gate, set, samePeer); !errors.Is(err, errRelayHostObservationDenied) || fixture.transitions != 2 {
		t.Fatalf("wrong predecessor reapplied a terminal operation: %v", err)
	}
	stale := testRelayHostOperatorCommand(t, binding, host.confirmed, gate.secret, true, 0, 0, strings.Repeat("3", 64), device, initial.Binding)
	if _, _, err := collectRelayHostOperatorReply(ctx, gate, stale, samePeer); !errors.Is(err, errRelayHostObservationDenied) || fixture.transitions != 2 {
		t.Fatalf("stale assignment revision revoked a live operator: %v", err)
	}
	readAfterStale := testRelayHostOperatorCommand(t, binding, host.confirmed, gate.secret, false, 0, 0,
		strings.Repeat("6", 64), device, "")
	if result := apply(readAfterStale); result.AssignmentRevision != 1 || result.Scopes != mask || result.Changed {
		t.Fatalf("stale write disrupted the committed assignment: %+v", result)
	}
	same := testRelayHostOperatorCommand(t, binding, host.confirmed, gate.secret, true, mask, 1, strings.Repeat("3", 64), device, initial.Binding)
	if result := apply(same); result.AssignmentRevision != 1 || result.Changed || fixture.transitions != 2 {
		t.Fatalf("no-change assignment advanced authority: %+v", result)
	}
	revoke := testRelayHostOperatorCommand(t, binding, host.confirmed, gate.secret, true, 0, 1, strings.Repeat("4", 64), device, initial.Binding)
	if result := apply(revoke); result.AssignmentRevision != 2 || result.Scopes != 0 || !result.Changed || fixture.transitions != 4 {
		t.Fatalf("exact revocation did not retire all scoped permissions: %+v", result)
	}
	assertDeviceAuthority(fixture.openCommunitySession().Token, false)
}

func testRelayHostOperatorCommand(t *testing.T, binding relayHostBinding, head relayHostAuthorityHead, secret [32]byte,
	mutate bool, scopes relaypolicy.RelayOperatorScopes, revision uint64, operation, device, identity string) []byte {
	t.Helper()
	frame := make([]byte, 211, relayOperatorCommandBytes)
	frame[0], frame[1], frame[34] = relayOperatorControlOffer, 1, byte(scopes)
	if mutate {
		frame[33] = 1
	}
	binary.BigEndian.PutUint64(frame[35:43], revision)
	binary.BigEndian.PutUint64(frame[43:51], uint64(head.Revision))
	for i, value := range []string{head.Operation, head.Digest, operation, device, identity} {
		if _, err := hex.Decode(frame[51+32*i:83+32*i], []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	mac, err := relayHostMAC(secret, relayOperatorRequestDomain, binding.Project, binding.RelayID, binding.Generation,
		binding.RuntimeID, hex.EncodeToString(frame))
	if err != nil {
		t.Fatal(err)
	}
	return append(frame, mac...)
}
