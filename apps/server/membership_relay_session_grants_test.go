package main

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelaySessionGrantsRemainPinnedAcrossIndependentAdmission(t *testing.T) {
	ctx := t.Context()
	publisher, _, _, fixture := newDirectConsentPublisherFixture(t)
	gate := publisher.gate
	signer := newTestMemberSigner(83)
	proof := signTestRelayRoster(t, signer.root, signer.device, verifiedRelayRoster{}, fixture.now)
	roster := verifiedTestRelayRoster(t, proof)
	claim := relaySessionClaim{ProfileID: roster.profileID, DeviceID: proof.Approval.WriterDevice, RosterHead: roster.head, Scopes: relayDirectReceive}
	gate.runtime.authorizeSelected = relayLedgerSessionAuthority(relayDirectReceive)
	change := func(operation string, modify func(context.Context, *sql.Tx) error) {
		t.Helper()
		if _, err := gate.change(ctx, strings.Repeat(operation, 64), modify); err != nil {
			t.Fatal(err)
		}
	}
	issueGrant := func(ctx context.Context, tx *sql.Tx, id string) error {
		return relaypolicy.IssueGrant(ctx, tx, fixture.now, testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4}),
			relaypolicy.GrantRequest{ID: id, ProfileID: roster.profileID, Source: relaypolicy.OperatorGrant,
				ExpiresAt: fixture.now.Add(time.Hour)})
	}
	change("b", func(ctx context.Context, tx *sql.Tx) error {
		_, err := observeRelayRoster(ctx, tx, fixture.scope, roster.profileID, fixture.now, 15*time.Minute, 4, proof,
			func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
				return nil
			})
		if err != nil {
			return err
		}
		return issueGrant(ctx, tx, "original-grant")
	})
	var binding [32]byte
	binding[0] = 1
	begin := func(binding [32]byte) relayDeviceChallenge {
		t.Helper()
		challenge, err := gate.beginDeviceSession(ctx, binding, claim)
		if err != nil {
			t.Fatal(err)
		}
		return challenge
	}
	finish := func(wire relayDeviceChallenge, binding [32]byte, want error) string {
		t.Helper()
		challenge := relaySessionChallenge{Scope: fixture.scope, RuntimeID: wire.RuntimeID, Claim: claim,
			Nonce: wire.Nonce, IssuedMS: wire.IssuedMS, ExpiresMS: wire.ExpiresMS, binding: binding}
		signature := signRelaySessionTestChallenge(t, challenge, signer.device)
		token, err := gate.finishDeviceSession(ctx, binding, wire.Nonce, signature)
		if !errors.Is(err, want) || (token == "") != (want != nil) {
			t.Fatalf("finish = %v, want %v", err, want)
		}
		return token
	}
	resolve := func(token string, grant string, want error) {
		t.Helper()
		err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
			session, err := gate.runtime.resolveAuthorized(ctx, tx, token, binding, claim.Scopes)
			if session.GrantID != grant {
				t.Fatalf("resolved grant = %q, want %q", session.GrantID, grant)
			}
			return err
		})
		if !errors.Is(err, want) {
			t.Fatalf("resolve = %v, want %v", err, want)
		}
	}

	original := finish(begin(binding), binding, nil)
	resolve(original, "original-grant", nil)
	otherBinding := binding
	otherBinding[0]++
	pending := begin(otherBinding)

	change("c", func(ctx context.Context, tx *sql.Tx) error {
		return issueGrant(ctx, tx, "alternate-grant")
	})
	resolve(original, "original-grant", nil)
	// A V1 challenge does not ask the signed device to select one of
	// two bases, including when the ambiguity appears before finish.
	finish(pending, otherBinding, errRelayRosterDenied)
	if _, err := gate.beginDeviceSession(ctx, binding, claim); !errors.Is(err, errRelayRosterDenied) {
		t.Fatalf("ambiguous V1 begin = %v", err)
	}

	change("d", func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.Revoke(ctx, tx, fixture.now, relaypolicy.Revocation{GrantID: "original-grant"})
	})
	resolve(original, "", errRelayRosterDenied)
	finish(pending, otherBinding, errRelaySessionDenied)
	reissued := finish(begin(binding), binding, nil)
	resolve(reissued, "alternate-grant", nil)
}
