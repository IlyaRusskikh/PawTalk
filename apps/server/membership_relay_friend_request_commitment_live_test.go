//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// This exercises Host-v5 reservation and authenticated TLS metadata handoff.
// The ciphertext is opaque fixture data; native Signal validation is separate.
func TestFriendRequestCommitmentLivePinnedHostV5HTTPS(t *testing.T) {
	runOpaqueFriendHTTPWorldWithProtocol(t, "shorten", nil, nil, true, 5,
		func(mailbox relayDeviceMailbox, fixture *relayDirectRouteTestFixture) {
			ctx := t.Context()
			scope := fixture.scope
			requestID := strings.Repeat("9", 64)
			secret := sha256.Sum256([]byte("fixture-only DM10 signed request code"))
			codeDigest := sha256.Sum256(secret[:])
			code := base64.RawURLEncoding.EncodeToString(secret[:])
			recipientRoster, err := loadRelayRoster(ctx, fixture.store.db, scope, fixture.permission.RecipientID)
			if err != nil {
				t.Fatal(err)
			}
			_, err = mailbox.gate.change(ctx, strings.Repeat("a", 64), func(ctx context.Context, tx *sql.Tx) error {
				if _, err := tx.ExecContext(ctx, `INSERT INTO main.relay_friend_codes
					(relay_id,generation_id,code_id,code_digest,recipient_id,issuer_grant_id,issued_at_ms,expires_at_ms,use_limit)
					VALUES (?,?,?,?,?,?,?,?,1)`, scope.RelayID, scope.GenerationID, "dm10-commitment-code", codeDigest[:],
					fixture.permission.RecipientID, fixture.permission.RecipientGrantID,
					fixture.now.UnixMilli(), fixture.now.Add(time.Minute).UnixMilli()); err != nil {
					return err
				}
				if _, err := relaypolicy.RecordSignalPreKey(ctx, tx, scope, fixture.now,
					relaypolicy.SignalPreKeyPublication{ProfileID: fixture.permission.RecipientID,
						DeviceID: fixture.permission.RecipientDeviceID, RosterHead: recipientRoster.head,
						GrantID: fixture.permission.RecipientGrantID, ECPreKeyID: 31, PQPreKeyID: 32,
						ExpiresAtMS: fixture.now.Add(time.Minute).UnixMilli(), Proof: `{"fixture":"prekey"}`}, 8, 4); err != nil {
					return err
				}
				_, err := relaypolicy.ClaimSignalPreKey(ctx, tx, scope, fixture.now,
					relaypolicy.SignalPreKeyClaim{RequesterID: fixture.permission.SenderID,
						RequesterDeviceID: fixture.permission.SenderDeviceID, RequesterGrantID: fixture.permission.SenderGrantID,
						RecipientID: fixture.permission.RecipientID, RecipientDeviceID: fixture.permission.RecipientDeviceID,
						RecipientRosterHead: recipientRoster.head, RequestID: requestID, FriendCode: code})
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			mailbox.friendRequests = &relayFriendRequestPolicy{maxTTL: time.Minute,
				limits: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 4096,
					MaxReservedBytes: 16 << 10, MaxReservations: 4}}
			dial := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
			base := &managedAttachmentTestFixture{relaySessionTestFixture: fixture.relaySessionTestFixture}
			sender := dial(ctx)
			defer sender.connection.Close()
			receiver := dial(ctx)
			defer receiver.connection.Close()
			for _, party := range []struct {
				peer            *relayAttachmentHTTPTestPeer
				profile, device string
				key             ed25519.PrivateKey
				scopes          relayRequestScope
			}{
				{sender, fixture.permission.SenderID, fixture.permission.SenderDeviceID, fixture.senderSigner.device, relayRequestSubmit},
				{receiver, fixture.permission.RecipientID, fixture.permission.RecipientDeviceID, fixture.recipientSigner.device, relayRequestReceive},
			} {
				headers := signInRelayAttachmentHTTPTestPeer(t, ctx, party.peer, base,
					party.profile, party.device, party.scopes, party.key, "")
				if headers.Get("PawTalk-Decision-Head") != "1" {
					t.Fatal("qualified v5 header absent")
				}
			}
			requesterRoster, err := loadRelayRoster(ctx, fixture.store.db, scope, fixture.permission.SenderID)
			if err != nil {
				t.Fatal(err)
			}
			signalPublic := base64.RawURLEncoding.EncodeToString(append([]byte{5}, bytes.Repeat([]byte{7}, 32)...))
			identityFrame, err := signatureFrame(relaySignalIdentityDomain, "1", fixture.permission.SenderID,
				fixture.permission.SenderDeviceID, requesterRoster.head, signalPublic)
			if err != nil {
				t.Fatal(err)
			}
			deadline := fixture.now.Add(30 * time.Second).UnixMilli()
			root := base64.RawURLEncoding.EncodeToString(fixture.senderSigner.root.Public().(ed25519.PublicKey))
			commitment := relayFriendRequestCommitment{Version: 1, RelayID: scope.RelayID,
				GenerationID: scope.GenerationID, RequestID: requestID, RequestDigest: strings.Repeat("6", 64),
				RequesterID: fixture.permission.SenderID, RequesterRoot: root,
				RecipientID: fixture.permission.RecipientID, RecipientDeviceID: fixture.permission.RecipientDeviceID,
				ExpiresAtMS: deadline}
			frame, err := signatureFrame("pawtalk-friends-preaccept-request-commitment-v1",
				commitment.RelayID, commitment.GenerationID, commitment.RequestID, commitment.RequestDigest,
				commitment.RequesterID, commitment.RequesterRoot, commitment.RecipientID,
				commitment.RecipientDeviceID, strconv.FormatInt(deadline, 10))
			if err != nil {
				t.Fatal(err)
			}
			commitment.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(fixture.senderSigner.root, frame))
			raw, err := json.Marshal(commitment)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := verifyRelayFriendRequestCommitment(raw, scope, commitment.RequesterID,
				commitment.RecipientID, commitment.RecipientDeviceID, requestID, deadline); err != nil {
				t.Fatal(err)
			}
			body := map[string]any{"op": "submitDeviceFriend", "recipientId": commitment.RecipientID,
				"recipientDeviceId": commitment.RecipientDeviceID, "requestId": requestID, "friendCode": code,
				"expiresAtMs": deadline, "ciphertext": base64.StdEncoding.EncodeToString([]byte("opaque Signal fixture")),
				"rosterHead": requesterRoster.head, "signalPublicKey": signalPublic,
				"signature":         base64.RawURLEncoding.EncodeToString(ed25519.Sign(fixture.senderSigner.device, identityFrame)),
				"requestCommitment": commitment}
			var first, retry struct {
				Sequence string `json:"sequence"`
			}
			missing := map[string]any{}
			for key, value := range body {
				if key != "requestCommitment" {
					missing[key] = value
				}
			}
			readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, missing), http.StatusForbidden, nil)
			readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, body), http.StatusOK, &first)
			readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, body), http.StatusOK, &retry)
			if first.Sequence == "" || first != retry {
				t.Fatalf("non-idempotent submission: %+v %+v", first, retry)
			}
			var metadata relayFriendRequestSenderProof
			readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, map[string]any{
				"op": "getFriendIdentity", "senderId": commitment.RequesterID, "requestId": requestID,
			}), http.StatusOK, &metadata)
			if metadata.RequestCommitment == nil || *metadata.RequestCommitment != commitment {
				t.Fatal("authorized recipient did not get exact signed commitment")
			}
			changed := map[string]any{}
			for key, value := range body {
				changed[key] = value
			}
			wrong := commitment
			wrong.RequestDigest = strings.Repeat("7", 64)
			wrongFrame, err := signatureFrame("pawtalk-friends-preaccept-request-commitment-v1",
				wrong.RelayID, wrong.GenerationID, wrong.RequestID, wrong.RequestDigest,
				wrong.RequesterID, wrong.RequesterRoot, wrong.RecipientID,
				wrong.RecipientDeviceID, strconv.FormatInt(deadline, 10))
			if err != nil {
				t.Fatal(err)
			}
			wrong.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(fixture.senderSigner.root, wrongFrame))
			changed["requestCommitment"] = wrong
			readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, changed), http.StatusForbidden, nil)
		})
}
