//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestProtectedRelayOperatorPermanentOwnDevicePair(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx, gate := t.Context(), fixture.gate
	policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
	gate.operatorAccess = &policy
	server := httptest.NewTLSServer(newProtectedRelayOperatorHTTP(fixture.runtime, gate))
	t.Cleanup(server.Close)
	call := func(method, path string, body any) (int, []byte) {
		t.Helper()
		var data []byte
		if body != nil {
			var err error
			data, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
		}
		request, err := http.NewRequestWithContext(ctx, method, server.URL+path, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+fixture.member.Token)
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		raw, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, raw
	}
	post := func(path string, body any, status int) relayPermanentOwnDevicePairReply {
		t.Helper()
		code, raw := call(http.MethodPost, path, body)
		var reply relayPermanentOwnDevicePairReply
		if code != status || (code == http.StatusOK && json.Unmarshal(raw, &reply) != nil) {
			t.Fatalf("%s: expected %d, got %d: %s", path, status, code, raw)
		}
		return reply
	}

	post(relayOperatorOwnDevicePairIssuePath, map[string]any{}, http.StatusNotFound)
	server.Close()
	gate.runtime.ownDeviceSync = true // This fixture opts in, as with the private mailbox tests.
	server = httptest.NewTLSServer(newProtectedRelayOperatorHTTP(fixture.runtime, gate))
	t.Cleanup(server.Close)
	post(relayOperatorOwnDevicePairIssuePath, map[string]any{}, http.StatusForbidden)
	if fixture.transitions != 0 {
		t.Fatal("an unassigned Community owner reached Host mutation")
	}

	friends := newTestMemberSigner(71)
	sibling := newTestMemberSigner(72).device
	proof := signTestRelayRoster(t, friends.root, friends.device, verifiedRelayRoster{}, fixture.clock, sibling)
	roster := verifiedTestRelayRoster(t, proof)
	key := relayPermanentOwnDevicePairKey{profile: roster.profileID,
		devices: [2]string{proof.Record.Devices[0].DeviceID, proof.Record.Devices[1].DeviceID}}
	signers := [2]ed25519.PrivateKey{friends.device, sibling}
	if publicKeyID(friends.device.Public().(ed25519.PublicKey)) != key.devices[0] {
		signers[0], signers[1] = signers[1], signers[0]
	}
	const grantID = "fixture-permanent-pair"
	stamp := fixture.clock
	_, err := gate.change(ctx, strings.Repeat("1", 64), func(ctx context.Context, tx *sql.Tx) error {
		if err := relaypolicy.EnsureRelayOperatorSchema(ctx, tx); err != nil {
			return err
		}
		operator, err := fixture.runtime.store.relayOperatorBinding(ctx, tx, fixture.scope, fixture.member.DeviceID)
		if err != nil {
			return err
		}
		if _, _, err := relaypolicy.SetRelayOperatorScopes(ctx, tx, operator, 0, relayOperatorMutationScopes); err != nil {
			return err
		}
		if err := relaypolicy.IssueGrant(ctx, tx, stamp, policy, relaypolicy.GrantRequest{ID: grantID,
			ProfileID: key.profile, Source: relaypolicy.OperatorGrant, ExpiresAt: stamp.Add(5 * time.Minute)}); err != nil {
			return err
		}
		_, err = observeRelayRoster(ctx, tx, fixture.scope, key.profile, stamp, 15*time.Minute, 4, proof,
			func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
				return nil
			})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	var access relayOperatorAccessReply
	if code, raw := call(http.MethodGet, relayOperatorAccessPath, nil); code != http.StatusOK || json.Unmarshal(raw, &access) != nil {
		t.Fatalf("operator access: %d %s", code, raw)
	}
	actor := relaypolicy.RelayOperatorBinding{Room: fixture.scope, CutoverDigest: access.CutoverDigest,
		OriginalProfileID: access.OriginalProfileID, EffectiveProfileID: access.EffectiveProfileID, DeviceID: access.DeviceID}
	until := fixture.clock.Add(30 * time.Second).UnixMilli()
	terms := relayPermanentOwnDeviceTerms{pair: key, category: relayPermanentOwnDevicePairCategory, rosterHead: roster.head,
		grant: grantID, nonce: strings.Repeat("a", 64), expiresMS: fixture.clock.Add(3 * time.Minute).UnixMilli(), confirmUntilMS: until}
	signed := func(request relayPermanentOwnDevicePairRequest) map[string]any {
		t.Helper()
		terms := request.terms
		frame, err := request.frame()
		if err != nil {
			t.Fatal(err)
		}
		body := map[string]any{
			"serverId": request.serverID, "cutoverDigest": actor.CutoverDigest, "relayId": actor.Room.RelayID,
			"generationId": actor.Room.GenerationID, "originalProfileId": actor.OriginalProfileID,
			"effectiveProfileId": actor.EffectiveProfileID, "deviceId": actor.DeviceID, "headRevision": request.head.Revision,
			"headOperation": request.head.Operation, "headDigest": request.head.Digest, "operationId": request.operation,
			"validUntilMs": request.untilMS, "signature": b64.EncodeToString(ed25519.Sign(fixture.communityKey.device, frame)),
			"profileId": terms.pair.profile, "firstDeviceId": terms.pair.devices[0], "secondDeviceId": terms.pair.devices[1],
			"firstRevision": terms.revisions[0], "secondRevision": terms.revisions[1],
		}
		if request.revoke {
			body["approvalDigest"] = request.approvalDigest
		} else {
			body["category"], body["rosterHead"], body["grantId"], body["nonce"] = terms.category, terms.rosterHead, terms.grant, terms.nonce
			body["expiresAtMs"], body["confirmUntilMs"] = terms.expiresMS, terms.confirmUntilMS
			for index, name := range [2]string{"firstConfirmation", "secondConfirmation"} {
				confirmation, err := relayPermanentOwnDeviceConfirmationFrame(request.approvalDigest, terms.pair.devices[index])
				if err != nil {
					t.Fatal(err)
				}
				body[name] = b64.EncodeToString(ed25519.Sign(signers[index], confirmation))
			}
		}
		return body
	}
	issueCall := func(terms relayPermanentOwnDeviceTerms, operation string, head relayHostAuthorityHead) map[string]any {
		t.Helper()
		digest, err := terms.digest(fixture.scope)
		if err != nil {
			t.Fatal(err)
		}
		return signed(relayPermanentOwnDevicePairRequest{serverID: access.ServerID, actor: actor, head: head,
			operation: strings.Repeat(operation, 64), untilMS: until, terms: terms, approvalDigest: digest})
	}

	issue := issueCall(terms, "2", access.Head)
	missingVote := maps.Clone(issue)
	missingVote["secondConfirmation"] = missingVote["firstConfirmation"]
	post(relayOperatorOwnDevicePairIssuePath, missingVote, http.StatusForbidden)
	wrongCategory := maps.Clone(issue)
	wrongCategory["category"] = "history"
	post(relayOperatorOwnDevicePairIssuePath, wrongCategory, http.StatusForbidden)
	invalidCAS := maps.Clone(issue)
	invalidCAS["firstRevision"] = nil
	post(relayOperatorOwnDevicePairIssuePath, invalidCAS, http.StatusBadRequest)
	staleReverseCAS := terms
	staleReverseCAS.revisions[1] = 1
	post(relayOperatorOwnDevicePairIssuePath, issueCall(staleReverseCAS, "3", access.Head), http.StatusForbidden)
	if fixture.transitions != 2 {
		t.Fatal("a denied approval prepared an authority transition")
	}
	if err := gate.authorityTransaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		for i, device := range key.devices {
			_, err := readRelayOwnDevicePermission(ctx, tx, fixture.scope, key.profile, device, key.devices[1-i])
			if !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("second-direction CAS failure left permission %d: %v", i, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	approved := post(relayOperatorOwnDevicePairIssuePath, issue, http.StatusOK)
	if approved.Head.Revision != access.Head.Revision+1 || approved.Head.Operation != issue["operationId"] ||
		approved.Revisions != [2]int64{1, 1} || approved.Revoked || approved.ExpiresAtMS != terms.expiresMS {
		t.Fatalf("wrong pair commit: %+v", approved)
	}
	if retry := post(relayOperatorOwnDevicePairIssuePath, issue, http.StatusOK); retry != approved || fixture.transitions != 4 {
		t.Fatalf("issue retry changed the authority: %+v", retry)
	}
	invalid := errors.New("roll back fixture corruption")
	for _, deletion := range []struct {
		query string
		args  []any
	}{
		{query: `DELETE FROM main.relay_permanent_own_device_pairs`},
		{query: `DELETE FROM main.relay_own_device_permissions WHERE sender_device_id=?`, args: []any{key.devices[1]}},
	} {
		if err := gate.authorityTransaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
			permission, err := readRelayOwnDevicePermission(ctx, tx, fixture.scope, key.profile, key.devices[0], key.devices[1])
			if err != nil {
				return err
			}
			if _, err := gate.runtime.ownDeviceRoster(ctx, tx, fixture.scope, permission, fixture.clock); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, deletion.query, deletion.args...); err != nil {
				return err
			}
			if _, err := gate.runtime.ownDeviceRoster(ctx, tx, fixture.scope, permission, fixture.clock); !errors.Is(err, errRelayDirectRouteDenied) {
				t.Fatalf("incomplete bilateral state authorized a direction: %v", err)
			}
			return invalid
		}); !errors.Is(err, invalid) {
			t.Fatal(err)
		}
	}
	revoke := relayPermanentOwnDevicePairRequest{serverID: access.ServerID, actor: actor, head: approved.Head,
		operation: strings.Repeat("4", 64), untilMS: until, terms: relayPermanentOwnDeviceTerms{pair: key, revisions: approved.Revisions},
		revoke: true, approvalDigest: approved.ApprovalDigest}
	revoked := post(relayOperatorOwnDevicePairRevokePath, signed(revoke), http.StatusOK)
	if !revoked.Revoked || revoked.Head.Revision != approved.Head.Revision+1 || revoked.Revisions != [2]int64{2, 2} {
		t.Fatalf("wrong pair revoke: %+v", revoked)
	}
	if retry := post(relayOperatorOwnDevicePairRevokePath, signed(revoke), http.StatusOK); retry != revoked || fixture.transitions != 6 {
		t.Fatalf("revoke retry changed the authority: %+v", retry)
	}
	post(relayOperatorOwnDevicePairIssuePath, issue, http.StatusConflict)
	if err := gate.authorityTransaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		for direction, device := range key.devices {
			permission, err := readRelayOwnDevicePermission(ctx, tx, fixture.scope, key.profile, device, key.devices[1-direction])
			if err != nil || !permission.Revoked || permission.Revision != 2 {
				t.Fatalf("direction %d remains usable: %+v %v", direction, permission, err)
			}
		}
		_, err := relaypolicy.ActiveGrantExpiry(ctx, tx, fixture.clock.UnixMilli(), key.profile, grantID)
		return err
	}); err != nil {
		t.Fatalf("pair revoke disturbed the independent grant: %v", err)
	}
	// An idempotent content issue must still check both live grants. The old
	// response cannot authorize the pair after the second invitation is revoked.
	gate.runtime.ownDeviceContent = true
	contentGrants := [2]string{strings.Repeat("6", 64), strings.Repeat("7", 64)}
	if _, err := gate.change(ctx, strings.Repeat("c", 64), func(ctx context.Context, tx *sql.Tx) error {
		if err := ensureRelayInvitations(ctx, tx); err != nil {
			return err
		}
		for i, device := range key.devices {
			record := relayInvitationRecord{relayInvitation: relayInvitation{ID: contentGrants[i], ProfileID: key.profile,
				ExpiresMS: stamp.Add(time.Minute).UnixMilli(), GrantExpiresMS: stamp.Add(5 * time.Minute).UnixMilli()},
				digest: strings.Repeat(string(rune('d'+i)), 64), issuer: actor, issuerRevision: 1}
			if err := createRelayInvitation(ctx, tx, relayInvitationPolicy{maxStored: 16,
				maxOutstandingPerIssuer: 16}, record, stamp.UnixMilli()); err != nil {
				return fmt.Errorf("create invitation %d: %w", i, err)
			}
			if err := relaypolicy.IssueGrant(ctx, tx, stamp, policy, relaypolicy.GrantRequest{ID: contentGrants[i],
				ProfileID: key.profile, Source: relaypolicy.OperatorGrant, ExpiresAt: stamp.Add(5 * time.Minute)}); err != nil {
				return err
			}
			if err := finishRelayInvitation(ctx, tx, fixture.scope, contentGrants[i], relayInvitationRedeemed, device); err != nil {
				return fmt.Errorf("redeem invitation %d: %w", i, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var contentAccess relayOperatorAccessReply
	if code, raw := call(http.MethodGet, relayOperatorAccessPath, nil); code != http.StatusOK || json.Unmarshal(raw, &contentAccess) != nil {
		t.Fatalf("content operator access: %d %s", code, raw)
	}
	contentTerms := relayPermanentOwnDeviceTerms{pair: key, category: relayOwnDeviceContentPurposeV2,
		rosterHead: roster.head, grants: contentGrants, nonce: strings.Repeat("e", 64),
		revisions: [2]int64{relayOwnDeviceContentRevisionFloor, relayOwnDeviceContentRevisionFloor},
		expiresMS: stamp.Add(3 * time.Minute).UnixMilli(), confirmUntilMS: until}
	contentDigest, err := contentTerms.digest(fixture.scope)
	if err != nil {
		t.Fatal(err)
	}
	contentRequest := relayPermanentOwnDevicePairRequest{serverID: contentAccess.ServerID, actor: actor,
		head: contentAccess.Head, operation: strings.Repeat("f", 64), untilMS: until,
		terms: contentTerms, approvalDigest: contentDigest, content: true}
	contentIssue := signed(contentRequest)
	delete(contentIssue, "grantId")
	contentIssue["firstGrantId"], contentIssue["secondGrantId"] = contentGrants[0], contentGrants[1]
	for i, field := range [2]string{"firstConfirmation", "secondConfirmation"} {
		frame, frameErr := relayOwnDeviceContentConfirmationFrameVersion(contentDigest, key.devices[i], true)
		if frameErr != nil {
			t.Fatal(frameErr)
		}
		contentIssue[field] = b64.EncodeToString(ed25519.Sign(signers[i], frame))
	}
	contentApproved := post(relayOperatorOwnDeviceContentIssuePath, contentIssue, http.StatusOK)
	if retry := post(relayOperatorOwnDeviceContentIssuePath, contentIssue, http.StatusOK); retry != contentApproved {
		t.Fatalf("content issue replay changed result: %+v", retry)
	}
	if _, err := gate.change(ctx, strings.Repeat("0", 64), func(ctx context.Context, tx *sql.Tx) error {
		_, err := relaypolicy.RevokeGrantLineage(ctx, tx, stamp, contentGrants[1])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if code, raw := call(http.MethodPost, relayOperatorOwnDeviceContentIssuePath, contentIssue); code == http.StatusOK {
		t.Fatalf("replay accepted after revoking second grant: %s", raw)
	}
}
