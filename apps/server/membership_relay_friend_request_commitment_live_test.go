//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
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
	runFriendRequestCommitmentLivePinnedHost(t, 5)
}

func TestFriendRequestCommitmentLivePinnedHostV6SuccessorClaimHTTPS(t *testing.T) {
	runFriendRequestCommitmentLivePinnedHost(t, 6)
}

func runFriendRequestCommitmentLivePinnedHost(t *testing.T, protocol int) {
	runOpaqueFriendHTTPWorldWithProtocol(t, "shorten", nil, nil, true, protocol,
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
				if party.scopes == relayRequestReceive {
					// The durable genesis must remain retryable after this receive
					// credential rotates. Its validity is bounded by the request,
					// current roster and grant, not the credential used first.
					mailbox.gate.runtime.mu.Lock()
					mailbox.gate.runtime.limits.SessionTTL = 10 * time.Second
					mailbox.gate.runtime.mu.Unlock()
				}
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
			deviceKey := base64.RawURLEncoding.EncodeToString(fixture.recipientSigner.device.Public().(ed25519.PublicKey))
			genesis := relayFriendDecisionGenesis{Version: 1,
				Scope: relayFriendDecisionGenesisScope{LocalProfileID: commitment.RecipientID,
					PeerProfileID: commitment.RequesterID, RequestID: requestID,
					RequestDigest: commitment.RequestDigest},
				HolderDeviceID: commitment.RecipientDeviceID, HolderDeviceKey: deviceKey,
				RosterHead: recipientRoster.head, IssuedAtMS: fixture.now.UnixMilli(), ExpiresAtMS: deadline}
			scopeBytes, err := json.Marshal([]string{genesis.Scope.LocalProfileID, genesis.Scope.PeerProfileID,
				genesis.Scope.RequestID, genesis.Scope.RequestDigest})
			if err != nil {
				t.Fatal(err)
			}
			genesisFrame, err := signatureFrame("pawtalk-friends-preaccept-decision-v1", "genesis",
				string(scopeBytes), genesis.HolderDeviceID, genesis.HolderDeviceKey, genesis.RosterHead,
				strconv.FormatInt(genesis.IssuedAtMS, 10), strconv.FormatInt(genesis.ExpiresAtMS, 10))
			if err != nil {
				t.Fatal(err)
			}
			genesis.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(fixture.recipientSigner.device, genesisFrame))
			genesisBody := map[string]any{"op": "confirmFriendDecisionGenesis", "requesterId": commitment.RequesterID,
				"requestId": requestID, "decisionGenesis": genesis}
			badGenesis := map[string]any{}
			for key, value := range genesisBody {
				badGenesis[key] = value
			}
			wrongGenesis := genesis
			wrongGenesis.Scope.RequestDigest = strings.Repeat("8", 64)
			badGenesis["decisionGenesis"] = wrongGenesis
			readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, badGenesis), http.StatusForbidden, nil)
			wrongRoster := genesis
			wrongRoster.RosterHead = strings.Repeat("a", 64)
			wrongRosterFrame, err := signatureFrame("pawtalk-friends-preaccept-decision-v1", "genesis",
				string(scopeBytes), wrongRoster.HolderDeviceID, wrongRoster.HolderDeviceKey,
				wrongRoster.RosterHead, strconv.FormatInt(wrongRoster.IssuedAtMS, 10),
				strconv.FormatInt(wrongRoster.ExpiresAtMS, 10))
			if err != nil {
				t.Fatal(err)
			}
			wrongRoster.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(fixture.recipientSigner.device, wrongRosterFrame))
			badGenesis["decisionGenesis"] = wrongRoster
			readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, badGenesis), http.StatusForbidden, nil)
			readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, genesisBody), http.StatusForbidden, nil)
			readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, genesisBody), http.StatusOK, nil)
			readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, genesisBody), http.StatusOK, nil)
			pinned, err := fixture.store.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			head, _, err := relaypolicy.ReadFriendDecisionCommitment(ctx, pinned, scope, commitment.RequesterID, requestID)
			_ = pinned.Rollback()
			rawGenesis, marshalErr := json.Marshal(genesis)
			genesisDigest := sha256.Sum256(rawGenesis)
			if err != nil || marshalErr != nil || head.Phase != "ACTIVE" || head.Epoch != 1 ||
				head.HeadDigest != hex.EncodeToString(genesisDigest[:]) {
				t.Fatalf("signed genesis did not become Host-pinned holder: %+v %v %v", head, err, marshalErr)
			}
			requestBytes := sha256.Sum256([]byte("opaque Signal fixture"))
			readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, map[string]any{
				"op": "acknowledgeFriend", "senderId": commitment.RequesterID,
				"requestId": requestID, "digest": hex.EncodeToString(requestBytes[:]),
			}), http.StatusOK, nil)
			successor := newTestMemberSigner(73)
			transfer := relayFriendDecisionTransfer{Version: 1, Scope: genesis.Scope,
				FromEpoch: 1, ToEpoch: 2, FromDeviceID: commitment.RecipientDeviceID,
				ToDeviceID:  fixture.sibling,
				ToDeviceKey: base64.RawURLEncoding.EncodeToString(successor.device.Public().(ed25519.PublicKey)),
				RosterHead:  recipientRoster.head, Predecessor: head.HeadDigest,
				IssuedAtMS: fixture.now.UnixMilli(), ExpiresAtMS: deadline}
			signTransfer := func(proof relayFriendDecisionTransfer) relayFriendDecisionTransfer {
				t.Helper()
				frame, err := signatureFrame("pawtalk-friends-preaccept-decision-v1", "transfer",
					string(scopeBytes), strconv.Itoa(proof.FromEpoch), strconv.Itoa(proof.ToEpoch),
					proof.FromDeviceID, proof.ToDeviceID, proof.ToDeviceKey, proof.RosterHead,
					proof.Predecessor, strconv.FormatInt(proof.IssuedAtMS, 10), strconv.FormatInt(proof.ExpiresAtMS, 10))
				if err != nil {
					t.Fatal(err)
				}
				proof.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(fixture.recipientSigner.device, frame))
				return proof
			}
			transfer = signTransfer(transfer)
			transferBody := map[string]any{"op": "beginFriendDecisionTransfer",
				"requesterId": commitment.RequesterID, "requestId": requestID, "decisionTransfer": transfer}
			badTransfer := map[string]any{"op": "beginFriendDecisionTransfer",
				"requesterId": commitment.RequesterID, "requestId": requestID,
				"decisionTransfer": func() relayFriendDecisionTransfer {
					wrong := transfer
					wrong.ToDeviceID = strings.Repeat("f", 64)
					return signTransfer(wrong)
				}()}
			readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, badTransfer), http.StatusForbidden, nil)
			wrongHead := transfer
			wrongHead.Predecessor = strings.Repeat("d", 64)
			badTransfer["decisionTransfer"] = signTransfer(wrongHead)
			readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, badTransfer), http.StatusForbidden, nil)
			readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, transferBody), http.StatusForbidden, nil)
			readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, transferBody), http.StatusOK, nil)
			readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, transferBody), http.StatusOK, nil)
			pinned, err = fixture.store.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			head, _, err = relaypolicy.ReadFriendDecisionCommitment(ctx, pinned, scope, commitment.RequesterID, requestID)
			_ = pinned.Rollback()
			transferRaw, marshalErr := json.Marshal(transfer)
			transferDigest := sha256.Sum256(transferRaw)
			if err != nil || marshalErr != nil || head.Phase != "TRANSFERRING" || head.Epoch != 1 ||
				head.PendingDigest != hex.EncodeToString(transferDigest[:]) || head.CurrentDeviceID != transfer.FromDeviceID {
				t.Fatalf("signed transfer did not pin intent: %+v %v %v", head, err, marshalErr)
			}
			ack := relayFriendDecisionRequesterAck{Version: 1, Kind: "handoff-ack",
				RequestID: requestID, RequestDigest: commitment.RequestDigest,
				IntentDigest: head.PendingDigest, FromEpoch: transfer.FromEpoch, ToEpoch: transfer.ToEpoch,
				FromDeviceID: transfer.FromDeviceID, ToDeviceID: transfer.ToDeviceID,
				Predecessor: transfer.Predecessor, IssuedAtMS: fixture.now.UnixMilli()}
			signAck := func(proof relayFriendDecisionRequesterAck) relayFriendDecisionRequesterAck {
				t.Helper()
				frame, err := signatureFrame("pawtalk-friends-preaccept-decision-ack-v1",
					proof.RequestID, proof.RequestDigest, proof.IntentDigest,
					strconv.Itoa(proof.FromEpoch), strconv.Itoa(proof.ToEpoch),
					proof.FromDeviceID, proof.ToDeviceID, proof.Predecessor,
					strconv.FormatInt(proof.IssuedAtMS, 10))
				if err != nil {
					t.Fatal(err)
				}
				proof.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(fixture.senderSigner.root, frame))
				return proof
			}
			ack = signAck(ack)
			ackBody := map[string]any{"op": "ackFriendDecisionTransfer", "requesterId": commitment.RequesterID,
				"requestId": requestID, "decisionTransfer": transfer, "decisionAck": ack}
			readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, ackBody), http.StatusForbidden, nil)
			wrongAck := ack
			wrongAck.IntentDigest = strings.Repeat("d", 64)
			ackBody["decisionAck"] = signAck(wrongAck)
			readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, ackBody), http.StatusForbidden, nil)
			ackBody["decisionAck"] = ack
			readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, ackBody), http.StatusOK, nil)
			readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, ackBody), http.StatusOK, nil)
			ackRaw, err := json.Marshal(ack)
			if err != nil {
				t.Fatal(err)
			}
			ackDigest := sha256.Sum256(ackRaw)
			var successorPeer *relayAttachmentHTTPTestPeer
			if protocol == 6 {
				successorPeer = dial(ctx)
				defer successorPeer.connection.Close()
				signInRelayAttachmentHTTPTestPeer(t, ctx, successorPeer, base, commitment.RecipientID,
					transfer.ToDeviceID, relayRequestReceive, successor.device, "")
				keyBytes := base64.RawURLEncoding.EncodeToString(append([]byte{5}, bytes.Repeat([]byte{7}, 32)...))
				pqBytes := base64.RawURLEncoding.EncodeToString(append([]byte{8}, bytes.Repeat([]byte{7}, 1568)...))
				signalSignature := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 64))
				published := relaySignalPreKeyProof{Version: 1, RelayID: scope.RelayID, GenerationID: scope.GenerationID,
					ProfileID: commitment.RecipientID, DeviceID: transfer.ToDeviceID, RosterHead: recipientRoster.head,
					ExpiresAtMS: fixture.now.Add(12 * time.Second).UnixMilli(), RegistrationID: 7,
					SignalPublicKey: keyBytes, SignedPreKeyID: 7, SignedPreKeyPublic: keyBytes,
					SignedPreKeySignature: signalSignature, ECPreKeyID: 41, ECPreKeyPublic: keyBytes,
					PQPreKeyID: 42, PQPreKeyPublic: pqBytes, PQPreKeySignature: signalSignature,
					Classification: "ordinary"}
				preKeyFrame, err := relaySignalPreKeyFrame(published)
				if err != nil {
					t.Fatal(err)
				}
				published.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(successor.device, preKeyFrame))
				readRelayAttachmentHTTPTestResponse(t, successorPeer.post(t, ctx,
					map[string]any{"op": "publishPreKey", "proof": published}), http.StatusOK, nil)
				claimBody := map[string]any{"op": "claimFriendDecisionSuccessorPreKey",
					"requesterId": commitment.RequesterID, "requestId": requestID,
					"decisionTransfer": transfer, "decisionAck": ack}
				readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, claimBody), http.StatusForbidden, nil)
				var claimed struct {
					Proof relaySignalPreKeyProof `json:"proof"`
				}
				readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, claimBody), http.StatusOK, &claimed)
				if claimed.Proof != published {
					t.Fatal("F6 successor claim returned a different one-time publication")
				}
				var retry struct {
					Proof relaySignalPreKeyProof `json:"proof"`
				}
				readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, claimBody), http.StatusOK, &retry)
				if retry.Proof != published {
					t.Fatal("F6 exact retry changed publication")
				}
				badClaim := map[string]any{"op": "claimFriendDecisionSuccessorPreKey",
					"requesterId": commitment.RequesterID, "requestId": requestID,
					"decisionTransfer": transfer, "decisionAck": signAck(wrongAck)}
				readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, badClaim), http.StatusForbidden, nil)
				bearer := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x71}, 32))
				eventExpiry := fixture.now.Add(11 * time.Second).UnixMilli()
				issue := map[string]any{"op": "issueFriendDecisionSuccessorControl",
					"requesterId": commitment.RequesterID, "requestId": requestID,
					"decisionTransfer": transfer, "decisionAck": ack,
					"opaqueBearer": bearer, "expiresAtMs": eventExpiry}
				readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, issue), http.StatusForbidden, nil)
				mailbox.opaqueFriendLimits.MaxCapabilitiesPerRequest = 2
				readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, issue), http.StatusForbidden, nil)
				mailbox.opaqueFriendLimits.MaxCapabilitiesPerRequest = 4
				badIssue := map[string]any{"op": "issueFriendDecisionSuccessorControl",
					"requesterId": commitment.RequesterID, "requestId": requestID,
					"decisionTransfer": transfer, "decisionAck": signAck(wrongAck),
					"opaqueBearer": bearer, "expiresAtMs": eventExpiry}
				readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, badIssue), http.StatusForbidden, nil)
				var issued struct {
					ExpiresAtMS int64 `json:"expiresAtMs"`
				}
				readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, issue), http.StatusOK, &issued)
				newBearer := map[string]any{"op": "issueFriendDecisionSuccessorControl",
					"requesterId": commitment.RequesterID, "requestId": requestID,
					"decisionTransfer": transfer, "decisionAck": ack,
					"opaqueBearer": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x73}, 32)),
					"expiresAtMs":  eventExpiry}
				readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, newBearer), http.StatusForbidden, nil)
				if issued.ExpiresAtMS != eventExpiry {
					t.Fatal("successor control expiry changed")
				}
				readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, issue), http.StatusOK, &issued)
				packet := bytes.Repeat([]byte{0x53}, 512)
				eventID := strings.Repeat("d", 64)
				event := map[string]any{"op": "submitOpaqueFriendEvent",
					"recipientId": commitment.RecipientID, "recipientDeviceId": transfer.ToDeviceID,
					"requestId": requestID, "envelopeId": eventID,
					"opaqueBearer": bearer, "expiresAtMs": eventExpiry,
					"ciphertext": base64.StdEncoding.EncodeToString(packet)}
				var publishedEvent struct {
					Sequence string `json:"sequence"`
				}
				readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, event), http.StatusOK, &publishedEvent)
				if publishedEvent.Sequence == "" {
					t.Fatal("successor control page not queued")
				}
				successorPeer.connection.Close()
				successorPeer = dial(ctx)
				defer successorPeer.connection.Close()
				signInRelayAttachmentHTTPTestPeer(t, ctx, successorPeer, base, commitment.RecipientID,
					transfer.ToDeviceID, relayRequestReceive, successor.device, "")
				var pending struct {
					Items []relayPendingOpaqueFriendEvent `json:"items"`
				}
				readRelayAttachmentHTTPTestResponse(t, successorPeer.post(t, ctx,
					map[string]any{"op": "pendingOpaqueFriendEvent", "cursor": nil}), http.StatusOK, &pending)
				if len(pending.Items) != 1 || pending.Items[0].EventID != eventID {
					t.Fatalf("successor control page absent: %+v", pending)
				}
				var fetched relayMailboxCiphertextReply
				readRelayAttachmentHTTPTestResponse(t, successorPeer.post(t, ctx, map[string]any{
					"op": "fetchOpaqueFriendEvent", "senderId": commitment.RequesterID,
					"envelopeId": eventID,
				}), http.StatusOK, &fetched)
				if !bytes.Equal(fetched.Ciphertext, packet) {
					t.Fatal("successor control page changed during offline delivery")
				}
				packetDigest := sha256.Sum256(packet)
				readRelayAttachmentHTTPTestResponse(t, successorPeer.post(t, ctx, map[string]any{
					"op": "ackOpaqueFriendEvent", "senderId": commitment.RequesterID,
					"envelopeId": eventID, "digest": hex.EncodeToString(packetDigest[:]),
				}), http.StatusOK, nil)
				pending.Items = nil
				readRelayAttachmentHTTPTestResponse(t, successorPeer.post(t, ctx,
					map[string]any{"op": "pendingOpaqueFriendEvent", "cursor": nil}), http.StatusOK, &pending)
				if len(pending.Items) != 0 {
					t.Fatal("successor control remained after transport ACK")
				}
			}
			confirmation := relayFriendDecisionTransferConfirmation{Version: 1, Scope: genesis.Scope,
				TransferDigest: head.PendingDigest, RequesterAckDigest: hex.EncodeToString(ackDigest[:]),
				DeviceID: transfer.ToDeviceID, IssuedAtMS: fixture.now.UnixMilli()}
			confirmFrame, err := signatureFrame("pawtalk-friends-preaccept-decision-v1", "confirm",
				string(scopeBytes), confirmation.TransferDigest, confirmation.RequesterAckDigest,
				confirmation.DeviceID, strconv.FormatInt(confirmation.IssuedAtMS, 10))
			if err != nil {
				t.Fatal(err)
			}
			confirmation.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(successor.device, confirmFrame))
			confirmBody := map[string]any{"op": "confirmFriendDecisionTransfer", "requesterId": commitment.RequesterID,
				"requestId": requestID, "decisionTransfer": transfer, "decisionAck": ack,
				"decisionConfirmation": confirmation}
			readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, confirmBody), http.StatusForbidden, nil)
			if successorPeer == nil {
				successorPeer = dial(ctx)
				defer successorPeer.connection.Close()
				signInRelayAttachmentHTTPTestPeer(t, ctx, successorPeer, base, commitment.RecipientID,
					transfer.ToDeviceID, relayRequestReceive, successor.device, "")
			}
			wrongConfirmation := confirmation
			wrongConfirmation.RequesterAckDigest = strings.Repeat("f", 64)
			wrongFrame, err = signatureFrame("pawtalk-friends-preaccept-decision-v1", "confirm",
				string(scopeBytes), wrongConfirmation.TransferDigest, wrongConfirmation.RequesterAckDigest,
				wrongConfirmation.DeviceID, strconv.FormatInt(wrongConfirmation.IssuedAtMS, 10))
			if err != nil {
				t.Fatal(err)
			}
			wrongConfirmation.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(successor.device, wrongFrame))
			confirmBody["decisionConfirmation"] = wrongConfirmation
			readRelayAttachmentHTTPTestResponse(t, successorPeer.post(t, ctx, confirmBody), http.StatusForbidden, nil)
			confirmBody["decisionConfirmation"] = confirmation
			readRelayAttachmentHTTPTestResponse(t, successorPeer.post(t, ctx, confirmBody), http.StatusOK, nil)
			readRelayAttachmentHTTPTestResponse(t, successorPeer.post(t, ctx, confirmBody), http.StatusOK, nil)
			pinned, err = fixture.store.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			head, _, err = relaypolicy.ReadFriendDecisionCommitment(ctx, pinned, scope, commitment.RequesterID, requestID)
			_ = pinned.Rollback()
			confirmRaw, marshalErr := json.Marshal(confirmation)
			confirmDigest := sha256.Sum256(confirmRaw)
			if err != nil || marshalErr != nil || head.Phase != "ACTIVE" || head.Epoch != 2 ||
				head.CurrentDeviceID != transfer.ToDeviceID || head.HeadDigest != hex.EncodeToString(confirmDigest[:]) {
				t.Fatalf("successor did not become Host-pinned holder: %+v %v %v", head, err, marshalErr)
			}
			if protocol == 6 {
				readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, map[string]any{
					"op": "claimFriendDecisionSuccessorPreKey", "requesterId": commitment.RequesterID,
					"requestId": requestID, "decisionTransfer": transfer, "decisionAck": ack,
				}), http.StatusForbidden, nil)
				readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, map[string]any{
					"op": "issueFriendDecisionSuccessorControl", "requesterId": commitment.RequesterID,
					"requestId": requestID, "decisionTransfer": transfer, "decisionAck": ack,
					"opaqueBearer": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x72}, 32)),
					"expiresAtMs":  fixture.now.Add(11 * time.Second).UnixMilli(),
				}), http.StatusForbidden, nil)
			}
			if _, err := mailbox.gate.change(ctx, strings.Repeat("b", 64), func(ctx context.Context, tx *sql.Tx) error {
				_, err := relaypolicy.RevokeGrantLineage(ctx, tx, fixture.now, fixture.permission.RecipientGrantID)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, genesisBody), http.StatusForbidden, nil)
			readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, transferBody), http.StatusForbidden, nil)
			readRelayAttachmentHTTPTestResponse(t, successorPeer.post(t, ctx, confirmBody), http.StatusForbidden, nil)
		})
}
