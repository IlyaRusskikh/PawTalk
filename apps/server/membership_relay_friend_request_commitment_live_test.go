//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// This exercises Host-v5 reservation and authenticated TLS metadata handoff.
// The ciphertext is opaque fixture data; native Signal validation is separate.
func TestFriendRequestCommitmentLivePinnedHostV5HTTPS(t *testing.T) {
	runFriendRequestCommitmentLivePinnedHost(t, 5, false, "", nil)
}

func TestFriendRequestCommitmentLivePinnedHostV6SuccessorClaimHTTPS(t *testing.T) {
	runFriendRequestCommitmentLivePinnedHost(t, 6, false, "", nil)
}

func TestFriendRequestCommitmentNativeSuccessorPinnedHostV6HTTPS(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native Client qualification requires Windows")
	}
	runFriendRequestCommitmentLivePinnedHost(t, 6, true, "", nil)
}

func TestFriendRequestCommitmentNativeAllHolderOutcomesPinnedHostV6HTTPS(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native Client qualification requires Windows")
	}
	var baseline []friendDecisionWireShape
	for _, kind := range []string{"shorten", "withdraw"} {
		t.Run(kind, func(t *testing.T) {
			var transcript []friendDecisionWireShape
			runFriendRequestCommitmentLivePinnedHost(t, 6, true, kind, &transcript)
			if len(transcript) < 15 {
				t.Fatalf("incomplete all-holder HTTP transcript: %d operations", len(transcript))
			}
			if baseline == nil {
				baseline = transcript
			} else if !slices.Equal(baseline, transcript) {
				t.Fatalf("Relay-visible transcript differs: first=%v, %s=%v", baseline, kind, transcript)
			}
		})
	}
}

type friendDecisionWireShape struct {
	op, authorizationClass                                                string
	responseShape, contentType, storageClass, controlClass                string
	requestBytes, responseBytes, status, ciphertextBytes, credentialBytes int
	bearerBytes, requestIDBytes, scopes                                   int
	ttlMS                                                                 int64
	signalType                                                            byte
}

type friendDecisionObservedResponse struct {
	http.ResponseWriter
	status, bytes int
	body          []byte
}

func (w *friendDecisionObservedResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *friendDecisionObservedResponse) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}
func (w *friendDecisionObservedResponse) Write(p []byte) (int, error) {
	w.bytes += len(p)
	if len(w.body)+len(p) <= 16<<10 {
		w.body = append(w.body, p...)
	}
	return w.ResponseWriter.Write(p)
}

func friendDecisionResponseShape(body []byte) string {
	var value any
	if json.Unmarshal(body, &value) != nil {
		return "invalid-json"
	}
	var summarize func(any) any
	summarize = func(input any) any {
		switch item := input.(type) {
		case map[string]any:
			result := make(map[string]any, len(item))
			for key, value := range item {
				result[key] = summarize(value)
			}
			return result
		case []any:
			result := make([]any, len(item))
			for index, value := range item {
				result[index] = summarize(value)
			}
			return result
		case string:
			if len(item) == 32 && validHexID(item, 32) {
				return "opaque-string-32"
			}
			if len(item) > 32 {
				return "opaque-string-" + strconv.Itoa(len(item))
			}
			return item
		case float64:
			return "number"
		default:
			return input
		}
	}
	shape, _ := json.Marshal(summarize(value))
	return string(shape)
}

func runFriendRequestCommitmentLivePinnedHost(t *testing.T, protocol int, nativeSuccessor bool,
	outcomeKind string, transcript *[]friendDecisionWireShape) {
	runOpaqueFriendHTTPWorldWithProtocol(t, "shorten", nil, nil, true, protocol,
		func(mailbox relayDeviceMailbox, fixture *relayDirectRouteTestFixture) {
			ctx := t.Context()
			scope := fixture.scope
			requestID := strings.Repeat("9", 64)
			successor := newTestMemberSigner(73)
			secret := sha256.Sum256([]byte("fixture-only DM10 signed request code"))
			codeDigest := sha256.Sum256(secret[:])
			code := base64.RawURLEncoding.EncodeToString(secret[:])
			recipientRoster, err := loadRelayRoster(ctx, fixture.store.db, scope, fixture.permission.RecipientID)
			if err != nil {
				t.Fatal(err)
			}
			var nativePrepared struct {
				RequestDigest         string                 `json:"requestDigest"`
				PreKeyProof           relaySignalPreKeyProof `json:"preKeyProof"`
				SenderSignalPublicKey string                 `json:"senderSignalPublicKey"`
			}
			var nativeHome string
			var nativeInput map[string]any
			if nativeSuccessor {
				_ = nativeRelayElectron(t)
				nativeHome = t.TempDir()
				senderRoster, err := loadRelayRoster(ctx, fixture.store.db, scope, fixture.permission.SenderID)
				if err != nil {
					t.Fatal(err)
				}
				pkcs8 := func(key ed25519.PrivateKey) string {
					der, err := x509.MarshalPKCS8PrivateKey(key)
					if err != nil {
						t.Fatal(err)
					}
					return base64.StdEncoding.EncodeToString(der)
				}
				party := func(profile, device, head string, signer testMemberSigner) map[string]any {
					return map[string]any{"profileId": profile, "deviceId": device,
						"rosterHead": head, "rootKey": pkcs8(signer.root), "deviceKey": pkcs8(signer.device)}
				}
				seed := sha256.Sum256([]byte("DM10 same protected native successor profiles"))
				nativeInput = map[string]any{"seed": hex.EncodeToString(seed[:]),
					"nowMs": fixture.now.UnixMilli(), "relayId": scope.RelayID,
					"generationId": scope.GenerationID, "requestId": requestID,
					"sender": party(fixture.permission.SenderID, fixture.permission.SenderDeviceID,
						senderRoster.head, fixture.senderSigner),
					"recipient": party(fixture.permission.RecipientID, fixture.permission.RecipientDeviceID,
						recipientRoster.head, fixture.recipientSigner),
					"successor": party(fixture.permission.RecipientID, fixture.sibling,
						recipientRoster.head, successor)}
				result := runNativeSuccessorPhase(t, nativeHome, "prepare", nativeInput)
				if json.Unmarshal(result, &nativePrepared) != nil ||
					!validHexID(nativePrepared.RequestDigest, 64) ||
					nativePrepared.PreKeyProof.DeviceID != fixture.sibling {
					t.Fatalf("native successor preparation invalid: %s", result)
				}
				nativeInput["prepared"] = json.RawMessage(result)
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
			if nativeSuccessor {
				mailbox.gate.runtime.mu.Lock()
				mailbox.gate.runtime.limits.ChallengeTTL = 10 * time.Second
				mailbox.gate.runtime.mu.Unlock()
			}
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
			if nativeSuccessor {
				signalPublic = nativePrepared.SenderSignalPublicKey
			}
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
			if nativeSuccessor {
				commitment.RequestDigest = nativePrepared.RequestDigest
			}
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
			genesisFrame, err := relayFriendDecisionSignatureFrame(protocol, "genesis",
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
			otherProtocol := 5
			if protocol == 5 {
				otherProtocol = 6
			}
			otherFrame, err := relayFriendDecisionSignatureFrame(otherProtocol, "genesis",
				string(scopeBytes), genesis.HolderDeviceID, genesis.HolderDeviceKey, genesis.RosterHead,
				strconv.FormatInt(genesis.IssuedAtMS, 10), strconv.FormatInt(genesis.ExpiresAtMS, 10))
			if err != nil {
				t.Fatal(err)
			}
			otherGenesis := genesis
			otherGenesis.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(fixture.recipientSigner.device, otherFrame))
			badGenesis["decisionGenesis"] = otherGenesis
			readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, badGenesis), http.StatusForbidden, nil)
			wrongRoster := genesis
			wrongRoster.RosterHead = strings.Repeat("a", 64)
			wrongRosterFrame, err := relayFriendDecisionSignatureFrame(protocol, "genesis",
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
			transfer := relayFriendDecisionTransfer{Version: 1, Scope: genesis.Scope,
				FromEpoch: 1, ToEpoch: 2, FromDeviceID: commitment.RecipientDeviceID,
				ToDeviceID:  fixture.sibling,
				ToDeviceKey: base64.RawURLEncoding.EncodeToString(successor.device.Public().(ed25519.PublicKey)),
				RosterHead:  recipientRoster.head, Predecessor: head.HeadDigest,
				IssuedAtMS: fixture.now.UnixMilli(), ExpiresAtMS: deadline}
			var signedTransferFrame []byte
			signTransfer := func(proof relayFriendDecisionTransfer) relayFriendDecisionTransfer {
				t.Helper()
				frame, err := relayFriendDecisionSignatureFrame(protocol, "transfer",
					string(scopeBytes), strconv.Itoa(proof.FromEpoch), strconv.Itoa(proof.ToEpoch),
					proof.FromDeviceID, proof.ToDeviceID, proof.ToDeviceKey, proof.RosterHead,
					proof.Predecessor, strconv.FormatInt(proof.IssuedAtMS, 10), strconv.FormatInt(proof.ExpiresAtMS, 10))
				if err != nil {
					t.Fatal(err)
				}
				signedTransferFrame = frame
				proof.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(fixture.recipientSigner.device, frame))
				return proof
			}
			transfer = signTransfer(transfer)
			transferFrameDigest := sha256.Sum256(signedTransferFrame)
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
			otherTransferFrame, err := relayFriendDecisionSignatureFrame(otherProtocol, "transfer",
				string(scopeBytes), strconv.Itoa(transfer.FromEpoch), strconv.Itoa(transfer.ToEpoch),
				transfer.FromDeviceID, transfer.ToDeviceID, transfer.ToDeviceKey, transfer.RosterHead,
				transfer.Predecessor, strconv.FormatInt(transfer.IssuedAtMS, 10), strconv.FormatInt(transfer.ExpiresAtMS, 10))
			if err != nil {
				t.Fatal(err)
			}
			otherTransfer := transfer
			otherTransfer.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(fixture.recipientSigner.device, otherTransferFrame))
			badTransfer["decisionTransfer"] = otherTransfer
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
				if nativeSuccessor {
					published = nativePrepared.PreKeyProof
				} else {
					preKeyFrame, err := relaySignalPreKeyFrame(published)
					if err != nil {
						t.Fatal(err)
					}
					published.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(successor.device, preKeyFrame))
				}
				readRelayAttachmentHTTPTestResponse(t, successorPeer.post(t, ctx,
					map[string]any{"op": "publishPreKey", "proof": published}), http.StatusOK, nil)
				if nativeSuccessor {
					pinned, err = fixture.store.db.BeginTx(ctx, nil)
					if err != nil {
						t.Fatal(err)
					}
					head, _, err = relaypolicy.ReadFriendDecisionCommitment(ctx, pinned, scope, commitment.RequesterID, requestID)
					_ = pinned.Rollback()
					if err != nil || head.AckDigest != hex.EncodeToString(ackDigest[:]) {
						t.Fatal("native ACK not Host-pinned", err)
					}
					server, cert := newRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
					fingerprint := sha256.Sum256(cert.Certificate[0])
					nativeInput["dialOrigin"] = server.URL
					nativeInput["origin"] = "https://relay.pawtalk.net"
					nativeInput["certPem"] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
					nativeInput["fingerprint"] = hex.EncodeToString(fingerprint[:])
					nativeInput["genesis"] = genesis
					genesisFrameDigest := sha256.Sum256(genesisFrame)
					nativeInput["genesisFrameDigest"] = hex.EncodeToString(genesisFrameDigest[:])
					nativeInput["transferFrameDigest"] = hex.EncodeToString(transferFrameDigest[:])
					nativeInput["transfer"] = transfer
					nativeInput["ack"] = ack
					issuer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x41}, ed25519.SeedSize))
					public := issuer.Public().(ed25519.PublicKey)
					attestation := relayFriendDecisionHostAttestation{Schema: 2,
						Scope: relayCommunityAuthorityScope{Project: mailbox.gate.project,
							ServerID: strings.Repeat("d", 32), CutoverDigest: strings.Repeat("e", 64),
							RelayID: scope.RelayID, GenerationID: scope.GenerationID},
						Head: relayHostAuthorityHead{Revision: 6, Operation: strings.Repeat("a", 64), Digest: strings.Repeat("b", 64)},
						Decision: friendDecisionVerifyHead{RequesterID: commitment.RequesterID, RequestID: requestID,
							FriendRequestDigest: commitment.RequestDigest, RecipientID: commitment.RecipientID,
							CurrentDeviceID: head.CurrentDeviceID, Epoch: head.Epoch, HeadDigest: head.HeadDigest,
							Phase: head.Phase, PendingDigest: head.PendingDigest, AckDigest: head.AckDigest},
						ClientNonce: strings.Repeat("c", 64), ExpiresAtMS: fixture.now.Add(5 * time.Second).UnixMilli(),
						IssuerKeyID: publicKeyID(public)}
					frame, err := attestation.frame()
					if err != nil {
						t.Fatal(err)
					}
					attestation.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(issuer, frame))
					nativeInput["hostArtifact"] = attestation
					nativeInput["hostIssuerPublic"] = base64.RawURLEncoding.EncodeToString(public)
					for _, peer := range []*relayAttachmentHTTPTestPeer{sender, receiver, successorPeer} {
						readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, map[string]any{"op": "releaseSession"}), http.StatusOK, nil)
					}
					out := runNativeSuccessorPhase(t, nativeHome, "run", nativeInput)
					var nativeResult struct {
						RequestDigest    string `json:"requestDigest"`
						SuccessorSession bool   `json:"successorSession"`
						SuccessorBearer  string `json:"successorBearer"`
						Packets          []struct {
							Type  int `json:"type"`
							Bytes int `json:"bytes"`
						} `json:"packets"`
					}
					if json.Unmarshal(out, &nativeResult) != nil || nativeResult.RequestDigest != commitment.RequestDigest ||
						!nativeResult.SuccessorSession || len(nativeResult.Packets) < 2 || nativeResult.SuccessorBearer == "" {
						t.Fatalf("native successor transport incomplete: %s", out)
					}
					nativeInput["successorBearer"] = nativeResult.SuccessorBearer
					originalBearer := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x74}, 32))
					originalExpiry := fixture.now.Add(30 * time.Second).UnixMilli()
					nativeInput["originalBearer"] = originalBearer
					t.Logf("native successor pages through pinned HTTPS: %d", len(nativeResult.Packets))
					for _, party := range []struct {
						peer            *relayAttachmentHTTPTestPeer
						profile, device string
						scope           relayRequestScope
						key             ed25519.PrivateKey
					}{
						{sender, commitment.RequesterID, fixture.permission.SenderDeviceID, relayRequestSubmit, fixture.senderSigner.device},
						{receiver, commitment.RecipientID, commitment.RecipientDeviceID, relayRequestReceive, fixture.recipientSigner.device},
						{successorPeer, commitment.RecipientID, fixture.sibling, relayRequestReceive, successor.device},
					} {
						party.peer.credential = ""
						signInRelayAttachmentHTTPTestPeer(t, ctx, party.peer, base, party.profile, party.device, party.scope, party.key, "")
					}
					readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, map[string]any{
						"op": "issueOpaqueFriendCapability", "recipientId": commitment.RecipientID,
						"recipientDeviceId": commitment.RecipientDeviceID, "requestId": requestID,
						"opaqueBearer": originalBearer, "expiresAtMs": originalExpiry,
					}), http.StatusOK, nil)
				} else {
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
			}
			confirmation := relayFriendDecisionTransferConfirmation{Version: 1, Scope: genesis.Scope,
				TransferDigest: head.PendingDigest, RequesterAckDigest: hex.EncodeToString(ackDigest[:]),
				DeviceID: transfer.ToDeviceID, IssuedAtMS: fixture.now.UnixMilli()}
			confirmFrame, err := relayFriendDecisionSignatureFrame(protocol, "confirm",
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
			otherConfirmFrame, err := relayFriendDecisionSignatureFrame(otherProtocol, "confirm",
				string(scopeBytes), confirmation.TransferDigest, confirmation.RequesterAckDigest,
				confirmation.DeviceID, strconv.FormatInt(confirmation.IssuedAtMS, 10))
			if err != nil {
				t.Fatal(err)
			}
			otherConfirmation := confirmation
			otherConfirmation.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(successor.device, otherConfirmFrame))
			badConfirmFrameBody := map[string]any{"op": "confirmFriendDecisionTransfer", "requesterId": commitment.RequesterID,
				"requestId": requestID, "decisionTransfer": transfer, "decisionAck": ack, "decisionConfirmation": otherConfirmation}
			readRelayAttachmentHTTPTestResponse(t, successorPeer.post(t, ctx, badConfirmFrameBody), http.StatusForbidden, nil)
			wrongConfirmation := confirmation
			wrongConfirmation.RequesterAckDigest = strings.Repeat("f", 64)
			wrongFrame, err = relayFriendDecisionSignatureFrame(protocol, "confirm",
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
			if nativeSuccessor && outcomeKind != "" {
				for _, peer := range []*relayAttachmentHTTPTestPeer{sender, receiver, successorPeer} {
					readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx,
						map[string]any{"op": "releaseSession"}), http.StatusOK, nil)
				}
				var mu sync.Mutex
				stock := newRelayMailboxHTTPHandler(mailbox, 4)
				server, cert := newRelayAttachmentHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					body, _ := io.ReadAll(io.LimitReader(r.Body, 70<<10))
					r.Body = io.NopCloser(bytes.NewReader(body))
					var request struct {
						Op           string `json:"op"`
						Ciphertext   string `json:"ciphertext"`
						OpaqueBearer string `json:"opaqueBearer"`
						RequestID    string `json:"requestId"`
						ExpiresAtMS  int64  `json:"expiresAtMs"`
						Scopes       int    `json:"scopes"`
					}
					_ = json.Unmarshal(body, &request)
					if bytes.Contains(body, []byte(`"withdraw"`)) || bytes.Contains(body, []byte(`"shorten"`)) {
						t.Error("native preaccept semantic type escaped E2EE")
					}
					observed := &friendDecisionObservedResponse{ResponseWriter: w}
					stock.ServeHTTP(observed, r)
					authorization := r.Header.Get("Authorization")
					class := "none"
					if authorization != "" {
						if !strings.HasPrefix(authorization, "Bearer ptrel1.") {
							t.Error("unexpected native credential class")
						}
						class = "bearer"
					}
					shape := friendDecisionWireShape{op: request.Op, requestBytes: len(body),
						responseBytes: observed.bytes, status: observed.status,
						authorizationClass: class, credentialBytes: len(authorization),
						bearerBytes: len(request.OpaqueBearer), requestIDBytes: len(request.RequestID),
						scopes:        request.Scopes,
						responseShape: friendDecisionResponseShape(observed.body),
						contentType:   observed.Header().Get("Content-Type"),
						storageClass:  observed.Header().Get("PawTalk-Relay-Storage"),
						controlClass:  observed.Header().Get("PawTalk-Preaccept-Control")}
					if request.ExpiresAtMS != 0 {
						shape.ttlMS = request.ExpiresAtMS - fixture.now.UnixMilli()
					}
					if request.Ciphertext != "" {
						ciphertext, err := base64.StdEncoding.Strict().DecodeString(request.Ciphertext)
						if err != nil || len(ciphertext) == 0 {
							t.Error("invalid native Signal ciphertext")
						} else {
							shape.ciphertextBytes = len(ciphertext)
							shape.signalType = ciphertext[0]
						}
					}
					mu.Lock()
					*transcript = append(*transcript, shape)
					mu.Unlock()
				}))
				fingerprint := sha256.Sum256(cert.Certificate[0])
				nativeInput["dialOrigin"] = server.URL
				nativeInput["certPem"] = string(pem.EncodeToMemory(&pem.Block{
					Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
				nativeInput["fingerprint"] = hex.EncodeToString(fingerprint[:])
				issuer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x41}, ed25519.SeedSize))
				public := issuer.Public().(ed25519.PublicKey)
				artifact := relayFriendDecisionHostAttestation{Schema: 2,
					Scope: relayCommunityAuthorityScope{Project: mailbox.gate.project,
						ServerID: strings.Repeat("d", 32), CutoverDigest: strings.Repeat("e", 64),
						RelayID: scope.RelayID, GenerationID: scope.GenerationID},
					Head: relayHostAuthorityHead{Revision: 7, Operation: strings.Repeat("a", 64),
						Digest: strings.Repeat("b", 64)},
					Decision: friendDecisionVerifyHead{RequesterID: commitment.RequesterID,
						RequestID: requestID, FriendRequestDigest: commitment.RequestDigest,
						RecipientID: commitment.RecipientID, CurrentDeviceID: head.CurrentDeviceID,
						Epoch: head.Epoch, HeadDigest: head.HeadDigest, Phase: head.Phase,
						PendingDigest: head.PendingDigest, AckDigest: head.AckDigest},
					ClientNonce: strings.Repeat("f", 64), ExpiresAtMS: fixture.now.Add(5 * time.Second).UnixMilli(),
					IssuerKeyID: publicKeyID(public)}
				frame, err := artifact.frame()
				if err != nil {
					t.Fatal(err)
				}
				artifact.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(issuer, frame))
				nativeInput["hostArtifact"] = artifact
				nativeInput["kind"] = outcomeKind
				nativeInput["record"] = map[string]any{"version": 1,
					"scope": map[string]any{"localProfileId": commitment.RecipientID,
						"peerProfileId": commitment.RequesterID, "requestId": requestID,
						"requestDigest": commitment.RequestDigest},
					"genesis": genesis, "transfers": []any{map[string]any{
						"intent": transfer, "requesterAck": ack, "confirmation": confirmation}},
					"pending": nil, "closure": nil}
				out := runNativeSuccessorPhase(t, nativeHome, "outcome", nativeInput)
				var result struct {
					Kind              string                                          `json:"kind"`
					HistoricalHolders int                                             `json:"historicalHolders"`
					Receipts          []struct{ DeviceID, Outcome, Addressed string } `json:"receipts"`
				}
				if json.Unmarshal(out, &result) != nil || result.Kind != outcomeKind ||
					result.HistoricalHolders != 2 || len(result.Receipts) != 2 {
					t.Fatalf("incomplete all-holder native outcome: %s", out)
				}
				wantOutcome := "shortened"
				wantAddressed := "addressed-shortened-unverified"
				if outcomeKind == "withdraw" {
					wantOutcome = "closed"
					wantAddressed = "addressed-closed-unverified"
				}
				for index, receipt := range result.Receipts {
					wantStatus := "unconfirmed"
					if index == 1 {
						wantStatus = wantAddressed
					}
					if receipt.Outcome != wantOutcome || receipt.Addressed != wantStatus {
						t.Fatalf("unexpected addressed receipt %d: %+v", index, receipt)
					}
				}
				for _, peer := range []*relayAttachmentHTTPTestPeer{sender, receiver, successorPeer} {
					peer.credential = ""
				}
				for _, party := range []struct {
					peer            *relayAttachmentHTTPTestPeer
					profile, device string
					scope           relayRequestScope
					key             ed25519.PrivateKey
				}{
					{sender, commitment.RequesterID, fixture.permission.SenderDeviceID,
						relayRequestSubmit, fixture.senderSigner.device},
					{receiver, commitment.RecipientID, commitment.RecipientDeviceID,
						relayRequestReceive, fixture.recipientSigner.device},
					{successorPeer, commitment.RecipientID, fixture.sibling,
						relayRequestReceive, successor.device},
				} {
					signInRelayAttachmentHTTPTestPeer(t, ctx, party.peer, base,
						party.profile, party.device, party.scope, party.key, "")
				}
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

func runNativeSuccessorPhase(t *testing.T, home, phase string, input map[string]any) []byte {
	t.Helper()
	if phase != "prepare" && phase != "run" && phase != "outcome" {
		t.Fatal("invalid native successor phase")
	}
	electron := nativeRelayElectron(t)
	script, err := filepath.Abs(filepath.Join("..", "client", "windows", "tests",
		"friends-preaccept-successor-live-native.cjs"))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	command := exec.CommandContext(t.Context(), electron, script, home, phase)
	hideWindow(command)
	command.Env = os.Environ()
	command.Stdin = bytes.NewReader(wire)
	out, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("native successor %s: %v\n%s", phase, err, out)
	}
	var result []byte
	for _, line := range bytes.Split(out, []byte{'\n'}) {
		line = bytes.TrimSpace(line)
		if len(line) > 0 && line[0] == '{' && json.Valid(line) {
			result = line
		}
	}
	if result != nil {
		return result
	}
	t.Fatalf("native successor %s produced no JSON result: %s", phase, out)
	return nil
}
