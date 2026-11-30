//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func exerciseRefreshedConsentReceiptTLS(t *testing.T, ctx context.Context, publisher relayDirectConsentPublisher,
	fixture *relayDirectRouteTestFixture, host *directConsentHostFixture,
	sender, recipient, excluded *relayAttachmentHTTPTestPeer, recipientDevice relayDirectRoutePairDevice,
	originalDigest, firstContactDigest, attemptID string, ciphertext []byte, check string,
	open func(relayDirectRoutePairDevice, relayRequestScope) *relayAttachmentHTTPTestPeer,
) {
	t.Helper()
	send := func(peer *relayAttachmentHTTPTestPeer, request map[string]any, status int, response any) {
		t.Helper()
		readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, request), status, response)
	}
	// Both recipient-profile devices remain authorized under a new signed
	// roster. The receipt itself stays tied to the original exact allocation.
	writer, sibling := newTestMemberSigner(72), newTestMemberSigner(73)
	if _, err := publisher.gate.change(ctx, strings.Repeat("4", 64), func(ctx context.Context, tx *sql.Tx) error {
		previous, err := loadRelayRoster(ctx, tx, fixture.scope, recipientDevice.ProfileID)
		if err != nil {
			return err
		}
		proof := signTestRelayRoster(t, writer.root, writer.device, previous.verifiedRelayRoster, fixture.now, sibling.device)
		decision, err := observeRelayRoster(ctx, tx, fixture.scope, recipientDevice.ProfileID, fixture.now, 15*time.Minute, 4, proof,
			func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
				return nil
			})
		if err != nil || decision != relayRosterAccepted {
			t.Fatalf("install signed receipt recipient roster: %q, %v", decision, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	issue := map[string]any{"op": "issueDirectConsentRefresh", "digest": originalDigest}
	send(recipient, issue, http.StatusForbidden, nil)
	publisher.gate.runtime.discardCredential(recipient.credential)
	publisher.gate.runtime.discardCredential(excluded.credential)
	recipient = open(recipientDevice, relayDirectConsentSessionScopes|relayRequestReceive)
	siblingDevice := recipientDevice
	siblingDevice.DeviceID = fixture.permission.RecipientDeviceID
	excluded = open(siblingDevice, relayDirectConsentSessionScopes)

	oldRead := map[string]any{"op": "getConsentReceipt", "digest": originalDigest}
	send(sender, oldRead, http.StatusForbidden, nil)
	var next relayDirectConsentIssueReply
	send(sender, issue, http.StatusOK, &next)
	if !validHexID(next.Digest, 64) || next.Digest == originalDigest || next.PeerDeviceID != recipientDevice.DeviceID {
		t.Fatalf("wrong refresh for original receipt holder: %+v", next)
	}
	read := map[string]any{"op": "getRefreshedConsentReceipt", "digest": next.Digest, "anchorDigest": originalDigest}
	send(sender, read, http.StatusForbidden, nil)
	confirm := map[string]any{"op": "confirmDirectConsentRefresh", "digest": next.Digest, "anchorDigest": originalDigest}
	var result struct{ Committed bool }
	send(sender, confirm, http.StatusOK, &result)
	if result.Committed {
		t.Fatal("a single fresh confirmation opened receipt access")
	}
	send(sender, read, http.StatusForbidden, nil)
	send(recipient, confirm, http.StatusOK, &result)
	if !result.Committed {
		t.Fatal("the two fresh confirmations did not activate the exact pair")
	}

	before := host.transitions
	send(recipient, read, http.StatusForbidden, nil)
	send(excluded, read, http.StatusForbidden, nil)
	send(sender, map[string]any{"op": "getRefreshedConsentReceipt", "digest": next.Digest, "anchorDigest": firstContactDigest},
		http.StatusForbidden, nil)
	send(sender, oldRead, http.StatusForbidden, nil)
	send(recipient, map[string]any{"op": "publishConsentReceipt", "digest": next.Digest,
		"ciphertext": base64.StdEncoding.EncodeToString(ciphertext)}, http.StatusForbidden, nil)
	send(sender, map[string]any{"op": "claimConsentPreKey", "digest": next.Digest, "attemptId": attemptID},
		http.StatusForbidden, nil)
	for range 2 {
		var recovered struct{ Ciphertext []byte }
		send(sender, read, http.StatusOK, &recovered)
		if !bytes.Equal(recovered.Ciphertext, ciphertext) {
			t.Fatalf("recovered ciphertext = %x, want original %x", recovered.Ciphertext, ciphertext)
		}
	}
	send(excluded, map[string]any{"op": "getRefreshedConsentReceipt", "digest": next.Digest, "anchorDigest": originalDigest,
		"ciphertext": base64.StdEncoding.EncodeToString(ciphertext)}, http.StatusForbidden, nil)
	if host.transitions != before {
		t.Fatal("receipt reads or rejected requests advanced Host authority")
	}

	switch check {
	case "revoke":
		revoke := map[string]any{"op": "invalidateDirectConsent", "digest": next.Digest, "requestId": strings.Repeat("8", 64)}
		send(recipient, revoke, http.StatusOK, nil)
	case "expiry":
		// Model a shorter original retention without altering the saved bytes,
		// current route, or original collection. Only this subtest changes it.
		expiry := time.UnixMilli(fixture.now.Add(time.Second).UnixMilli())
		if _, err := publisher.gate.change(ctx, strings.Repeat("6", 64), func(ctx context.Context, tx *sql.Tx) error {
			result, err := tx.ExecContext(ctx, `UPDATE main.relay_consent_signal_receipts SET expires_at_ms=?
			WHERE relay_id=? AND generation_id=? AND consent_digest=? AND expires_at_ms>?`,
				expiry.UnixMilli(), fixture.scope.RelayID, fixture.scope.GenerationID, originalDigest, expiry.UnixMilli())
			if err != nil {
				return err
			}
			if count, err := result.RowsAffected(); err != nil || count != 1 {
				t.Fatalf("shorten fixture receipt lifetime: updated=%d, err=%v", count, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		fence := publisher.gate.runtime.store.relayEffectFence()
		fence.Lock()
		fixture.now = expiry
		fence.Unlock()
		var status relayDirectConsentHTTPStatus
		send(sender, map[string]any{"op": "lookupDirectConsent", "digest": next.Digest}, http.StatusOK, &status)
		if !status.Active || status.ExpiresAtMS <= expiry.UnixMilli() {
			t.Fatalf("test did not isolate stored expiry from live route: %+v", status)
		}
	default:
		t.Fatalf("unknown refreshed receipt check %q", check)
	}
	send(sender, read, http.StatusForbidden, nil)
	var claims, receipts int
	if err := fixture.store.db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM main.relay_consent_signal_prekey_claims), "+
		"(SELECT count(*) FROM main.relay_consent_signal_receipts)").Scan(&claims, &receipts); err != nil || claims != 1 || receipts != 1 {
		t.Fatalf("refresh created or discarded original claim/receipt: claims=%d receipts=%d, %v", claims, receipts, err)
	}
}
