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
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// This qualifies the real pinned TLS/Host-gated Go transport with opaque
// equal-size payloads. The separate Electron test qualifies Signal bytes;
// joining both in one native run remains an acceptance gate.
func TestOpaqueFriendEventAndReceiptLiveHTTPShape(t *testing.T) {
	var first []int
	for _, kind := range []string{"shorten", "withdraw"} {
		t.Run(kind, func(t *testing.T) {
			shape := runOpaqueFriendHTTPWorld(t, kind, nil, nil)
			t.Logf("opaque HTTPS request/response shape: %v", shape)
			if first == nil {
				first = shape
			} else if !slices.Equal(first, shape) {
				t.Fatalf("opaque live HTTP shapes differ: first=%v, %s=%v", first, kind, shape)
			}
		})
	}
}

func TestOpaqueFriendControlPagesLiveHostV4HTTPS(t *testing.T) {
	for _, kind := range []string{"shorten", "withdraw"} {
		t.Run(kind, func(t *testing.T) {
			// Both kinds use identical opaque control-page admission and wire shape.
			// The plaintext remains exclusively inside the native Signal fixture.
			runOpaqueFriendHTTPWorldWithControl(t, kind, nil, nil, true)
		})
	}
}

func TestOpaqueFriendControlPagesLiveHostV5HTTPS(t *testing.T) {
	for _, kind := range []string{"shorten", "withdraw"} {
		t.Run(kind, func(t *testing.T) {
			runOpaqueFriendHTTPWorldWithProtocol(t, kind, nil, nil, true, 5, nil)
		})
	}
}

func TestOpaqueFriendControlExpiresWithPublishedRequest(t *testing.T) {
	runOpaqueFriendHTTPWorldWithHook(t, "shorten", nil, nil, true,
		func(mailbox relayDeviceMailbox, fixture *relayDirectRouteTestFixture) {
			ctx := t.Context()
			dial := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
			peer := dial(ctx)
			defer peer.connection.Close()
			base := &managedAttachmentTestFixture{relaySessionTestFixture: fixture.relaySessionTestFixture}
			signInRelayAttachmentHTTPTestPeer(t, ctx, peer, base,
				fixture.permission.RecipientID, fixture.permission.RecipientDeviceID,
				relayRequestSubmit|relayRequestReceive, fixture.recipientSigner.device, "")
			bearer := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
			request := map[string]any{"op": "issueOpaqueFriendControlCapability",
				"recipientId":       fixture.permission.SenderID,
				"recipientDeviceId": fixture.permission.SenderDeviceID,
				"requestId":         strings.Repeat("1", 64), "opaqueBearer": bearer,
				"expiresAtMs": fixture.now.Add(40 * time.Second).UnixMilli()}
			readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, request), http.StatusOK, nil)
			expired := fixture.now.Add(41 * time.Second)
			mailbox.gate.clock = func() time.Time { return expired }
			mailbox.gate.runtime.clock = func() time.Time { return expired }
			readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, request), http.StatusForbidden, nil)
			readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, map[string]any{
				"op": "submitOpaqueFriendEvent", "recipientId": fixture.permission.SenderID,
				"recipientDeviceId": fixture.permission.SenderDeviceID, "requestId": strings.Repeat("1", 64),
				"envelopeId": strings.Repeat("5", 64), "opaqueBearer": bearer,
				"expiresAtMs": fixture.now.Add(40 * time.Second).UnixMilli(),
				"ciphertext":  base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 1307)),
			}), http.StatusForbidden, nil)
		})
}

// Set PAWTALK_DM10_NATIVE_PACKETS_JSON to the opt-in encrypted packet export
// from friends-preaccept-continuation-native.cjs. It transports the exact
// native Signal bytes through the real Go route; the local native fixture
// separately opens them. The Go test devices are not those native identities,
// so this does not prove a single end-to-end application transcript.
func TestOpaqueFriendNativePacketsLiveHTTPShape(t *testing.T) {
	path := os.Getenv("PAWTALK_DM10_NATIVE_PACKETS_JSON")
	if path == "" {
		t.Skip("set PAWTALK_DM10_NATIVE_PACKETS_JSON to opt in to native packet transport")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var artifacts struct {
		Shorten  struct{ EventCiphertext, ReceiptCiphertext string } `json:"shorten"`
		Withdraw struct{ EventCiphertext, ReceiptCiphertext string } `json:"withdraw"`
	}
	if err := json.Unmarshal(data, &artifacts); err != nil {
		t.Fatal(err)
	}
	var first []int
	for _, entry := range []struct{ kind, event, receipt string }{
		{"shorten", artifacts.Shorten.EventCiphertext, artifacts.Shorten.ReceiptCiphertext},
		{"withdraw", artifacts.Withdraw.EventCiphertext, artifacts.Withdraw.ReceiptCiphertext},
	} {
		t.Run(entry.kind, func(t *testing.T) {
			event, err := base64.StdEncoding.Strict().DecodeString(entry.event)
			if err != nil {
				t.Fatal(err)
			}
			receipt, err := base64.StdEncoding.Strict().DecodeString(entry.receipt)
			if err != nil {
				t.Fatal(err)
			}
			if len(event) != 2961 || len(receipt) != 2122 {
				t.Fatal("unexpected native Signal packet sizes")
			}
			shape := runOpaqueFriendHTTPWorld(t, entry.kind, event, receipt)
			t.Logf("native Signal bytes carried by Relay: %v", shape)
			if first == nil {
				first = shape
			} else if !slices.Equal(first, shape) {
				t.Fatalf("native packet HTTP shapes differ: %v, %v", first, shape)
			}
		})
	}
}

func runOpaqueFriendHTTPWorld(t *testing.T, kind string, packet, receipt []byte) []int {
	return runOpaqueFriendHTTPWorldWithControl(t, kind, packet, receipt, false)
}

func runOpaqueFriendHTTPWorldWithControl(t *testing.T, kind string, packet, receipt []byte, control bool) []int {
	return runOpaqueFriendHTTPWorldWithHook(t, kind, packet, receipt, control, nil)
}

func runOpaqueFriendHTTPWorldWithHook(t *testing.T, kind string, packet, receipt []byte, control bool,
	hook func(relayDeviceMailbox, *relayDirectRouteTestFixture)) []int {
	return runOpaqueFriendHTTPWorldWithProtocol(t, kind, packet, receipt, control, 4, hook)
}

func runOpaqueFriendHTTPWorldWithProtocol(t *testing.T, kind string, packet, receipt []byte, control bool, protocol int,
	hook func(relayDeviceMailbox, *relayDirectRouteTestFixture)) []int {
	t.Helper()
	ctx := t.Context()
	scope, budget := testEmbeddedRelayBrokerConfig(t, "b")
	budget.MaxRecords = 8
	if control {
		budget.MaxRecords = 32
	}
	broker, err := openEmbeddedRelayBroker(ctx, t.TempDir(), scope, budget, 8192, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(broker.Close)
	publisher, _, host, fixture := newDirectConsentPublisherFixture(t, scope)
	previous := host.confirmed
	tx := fixture.tx(t)
	planned, err := publisher.gate.authority.planRelayPreacceptMigration(ctx, tx, previous, strings.Repeat("d", 64))
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := publisher.gate.authority.commitPreparedRelayPreacceptMigration(ctx, previous, planned); err != nil {
		t.Fatal(err)
	}
	host.confirmed = planned
	publisher.gate.authority.protocol = 4
	if protocol >= 5 {
		tx = fixture.tx(t)
		decision, err := publisher.gate.authority.planRelayDecisionHeadMigration(ctx, tx, planned, strings.Repeat("f", 64))
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		if err := publisher.gate.authority.commitPreparedRelayDecisionHeadMigration(ctx, planned, decision); err != nil {
			t.Fatal(err)
		}
		host.confirmed = decision
		publisher.gate.authority.protocol = 5
		if protocol == 6 {
			tx = fixture.tx(t)
			successor, err := publisher.gate.authority.planRelaySuccessorPreKeyMigration(ctx, tx, decision, strings.Repeat("6", 64))
			if err != nil {
				t.Fatal(err)
			}
			if err := tx.Rollback(); err != nil {
				t.Fatal(err)
			}
			if err := publisher.gate.authority.commitPreparedRelaySuccessorPreKeyMigration(ctx, decision, successor); err != nil {
				t.Fatal(err)
			}
			host.confirmed = successor
			publisher.gate.authority.protocol = 6
		}
	}
	sender, recipient := fixture.permission.SenderID, fixture.permission.RecipientID
	publisher.gate.runtime = fixture.runtime(t, relayRosterSessionAuthority(func(_ context.Context, _ membershipIdentityQuery,
		asked relaypolicy.FriendCodeScope, claim relaySessionClaim, _ relayRequestScope, at time.Time) (relayRosterSessionWindow, error) {
		grant := ""
		switch claim.ProfileID {
		case sender:
			grant = fixture.permission.SenderGrantID
		case recipient:
			grant = fixture.permission.RecipientGrantID
		default:
			return relayRosterSessionWindow{}, errRelaySessionDenied
		}
		return relayRosterSessionWindow{Scope: asked, Head: claim.RosterHead, GrantID: grant,
			Allowed: relayRequestSubmit | relayRequestReceive, ExpiresMS: at.Add(time.Minute).UnixMilli()}, nil
	}))
	requestID, eventID, receiptID := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	secret := sha256.Sum256([]byte("fixture-only DM10 friend code"))
	codeDigest := sha256.Sum256(secret[:])
	code := base64.RawURLEncoding.EncodeToString(secret[:])
	recipientRoster, err := loadRelayRoster(ctx, fixture.store.db, scope, recipient)
	if err != nil {
		t.Fatal(err)
	}
	envelope := relaypolicy.FriendRequestEnvelope{RequesterID: sender,
		RequesterDeviceID: fixture.permission.SenderDeviceID, RequesterGrantID: fixture.permission.SenderGrantID,
		RecipientID: recipient, RecipientDeviceID: fixture.permission.RecipientDeviceID,
		RecipientRosterHead: recipientRoster.head, RequestID: requestID,
		SenderSignalProof: `{"fixture":"signed in real native test"}`,
		QueueExpiresAt:    fixture.now.Add(50 * time.Second), Ciphertext: []byte("opaque original friend request")}
	_, err = publisher.gate.change(ctx, strings.Repeat("e", 64), func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO main.relay_friend_codes
			(relay_id,generation_id,code_id,code_digest,recipient_id,issuer_grant_id,issued_at_ms,expires_at_ms,use_limit)
			VALUES (?,?,?,?,?,?,?,?,1)`, scope.RelayID, scope.GenerationID, "dm10-code", codeDigest[:], recipient,
			fixture.permission.RecipientGrantID, fixture.now.UnixMilli(), fixture.now.Add(time.Minute).UnixMilli()); err != nil {
			return fmt.Errorf("seed code: %w", err)
		}
		if _, err := relaypolicy.RecordSignalPreKey(ctx, tx, scope, fixture.now,
			relaypolicy.SignalPreKeyPublication{ProfileID: recipient,
				DeviceID: fixture.permission.RecipientDeviceID, RosterHead: recipientRoster.head,
				GrantID: fixture.permission.RecipientGrantID, ECPreKeyID: 21, PQPreKeyID: 22,
				ExpiresAtMS: fixture.now.Add(time.Minute).UnixMilli(), Proof: `{"fixture":"prekey"}`}, 8, 4); err != nil {
			return fmt.Errorf("seed prekey: %w", err)
		}
		if _, err := relaypolicy.ClaimSignalPreKey(ctx, tx, scope, fixture.now,
			relaypolicy.SignalPreKeyClaim{RequesterID: sender,
				RequesterDeviceID: fixture.permission.SenderDeviceID,
				RequesterGrantID:  fixture.permission.SenderGrantID,
				RecipientID:       recipient, RecipientDeviceID: fixture.permission.RecipientDeviceID,
				RecipientRosterHead: recipientRoster.head, RequestID: requestID, FriendCode: code}); err != nil {
			return fmt.Errorf("claim prekey: %w", err)
		}
		_, err := relaypolicy.ReserveFriendRequest(ctx, tx, scope, fixture.now, code,
			relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 4096, MaxReservedBytes: 16 << 10, MaxReservations: 4}, envelope)
		if err != nil {
			return fmt.Errorf("reserve request: %w", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := relaypolicy.PublishReservedFriendRequest(ctx, fixture.store.db, broker, scope,
		func() time.Time { return fixture.now }, envelope); err != nil {
		t.Fatal(err)
	}
	capacity := relayCapacitySnapshot{relayID: scope.RelayID, generation: scope.GenerationID,
		maxQueuedBytes: 64 << 10, messageTTL: 2 * time.Hour}
	limits := relaypolicy.OpaqueFriendLimits{MaxCapabilities: 2, MaxRetainedEvents: 4,
		MaxEventsPerCapability: 2, MaxEnvelopeBytes: 4096, MaxReservedBytes: 16 << 10,
		MaxLifetime: time.Minute}
	if control {
		capacity.maxQueuedBytes = 256 << 10
		limits = relaypolicy.OpaqueFriendLimits{MaxCapabilities: 4, MaxCapabilitiesPerRequest: 4,
			MaxRetainedEvents: 32, MaxEventsPerCapability: 16, MaxEnvelopeBytes: 3072,
			MaxReservedBytes: 128 << 10, MaxLifetime: time.Minute}
	}
	mailbox := relayDeviceMailbox{gate: publisher.gate, broker: broker,
		friendRequests:    &relayFriendRequestPolicy{maxTTL: time.Minute},
		signalPreKeys:     &relaySignalPreKeyPolicy{maxTotal: 8, maxPerDevice: 4},
		qualifiedCapacity: &capacity, opaqueFriendLimits: &limits}
	if hook != nil {
		hook(mailbox, fixture)
		return nil
	}
	dial := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	base := &managedAttachmentTestFixture{relaySessionTestFixture: fixture.relaySessionTestFixture}
	open := func(profile, device string, key ed25519.PrivateKey, scopes relayRequestScope) *relayAttachmentHTTPTestPeer {
		t.Helper()
		peer := dial(ctx)
		headers := signInRelayAttachmentHTTPTestPeer(t, ctx, peer, base, profile, device, scopes, key, "")
		if headers.Get("PawTalk-Preaccept-Events") != "1" {
			t.Fatal("qualified Relay omitted preaccept feature")
		}
		if (headers.Get("PawTalk-Preaccept-Control") == "1") != control {
			t.Fatalf("control qualification header mismatch: %q", headers.Get("PawTalk-Preaccept-Control"))
		}
		return peer
	}
	requesterScopes := relayRequestSubmit
	receiverScopes := relayRequestReceive
	if control {
		requesterScopes |= relayRequestReceive
		receiverScopes |= relayRequestSubmit
	}
	requester := open(sender, fixture.permission.SenderDeviceID, fixture.senderSigner.device, requesterScopes)
	defer requester.connection.Close()
	receiver := open(recipient, fixture.permission.RecipientDeviceID, fixture.recipientSigner.device, receiverScopes)
	defer receiver.connection.Close()
	bearer := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	expires := fixture.now.Add(40 * time.Second).UnixMilli()
	var issued struct {
		ExpiresAtMS int64 `json:"expiresAtMs"`
	}
	readRelayAttachmentHTTPTestResponse(t, requester.post(t, ctx, map[string]any{
		"op": "issueOpaqueFriendCapability", "recipientId": recipient,
		"recipientDeviceId": fixture.permission.RecipientDeviceID, "requestId": requestID,
		"opaqueBearer": bearer, "expiresAtMs": expires,
	}), http.StatusOK, &issued)
	if issued.ExpiresAtMS != expires {
		t.Fatalf("issued unexpected expiry: %+v", issued)
	}
	if control {
		controlBearer := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))
		var reverse struct {
			ExpiresAtMS int64 `json:"expiresAtMs"`
		}
		issue := map[string]any{"op": "issueOpaqueFriendControlCapability", "recipientId": sender,
			"recipientDeviceId": fixture.permission.SenderDeviceID, "requestId": requestID,
			"opaqueBearer": controlBearer, "expiresAtMs": expires}
		readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, issue), http.StatusOK, &reverse)
		if reverse.ExpiresAtMS != expires {
			t.Fatalf("reverse expiry: %+v", reverse)
		}
		readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, issue), http.StatusOK, &reverse)
		for _, fill := range []byte{9, 10} {
			additional := map[string]any{}
			for key, value := range issue {
				additional[key] = value
			}
			additional["opaqueBearer"] = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32))
			readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, additional), http.StatusOK, nil)
		}
		full := map[string]any{}
		for key, value := range issue {
			full[key] = value
		}
		full["opaqueBearer"] = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{11}, 32))
		readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, full), http.StatusForbidden, nil)
		for _, changed := range []map[string]any{
			{"recipientId": recipient},
			{"requestId": strings.Repeat("f", 64)},
			{"recipientDeviceId": fixture.permission.RecipientDeviceID},
		} {
			wrong := map[string]any{}
			for key, value := range issue {
				wrong[key] = value
			}
			for key, value := range changed {
				wrong[key] = value
			}
			readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, wrong), http.StatusForbidden, nil)
		}
		readRelayAttachmentHTTPTestResponse(t, requester.post(t, ctx, issue), http.StatusForbidden, nil)
		page := bytes.Repeat([]byte{0x5a}, 1307)
		for index := 0; index < 16; index++ {
			pageID := fmt.Sprintf("%064x", index+20)
			post := map[string]any{"op": "submitOpaqueFriendEvent", "recipientId": sender,
				"recipientDeviceId": fixture.permission.SenderDeviceID, "requestId": requestID,
				"envelopeId": pageID, "opaqueBearer": controlBearer, "expiresAtMs": expires,
				"ciphertext": base64.StdEncoding.EncodeToString(page)}
			var published struct {
				Sequence string `json:"sequence"`
			}
			readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, post), http.StatusOK, &published)
			if published.Sequence == "" {
				t.Fatal("missing reverse page sequence")
			}
		}
		readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, map[string]any{
			"op": "submitOpaqueFriendEvent", "recipientId": sender,
			"recipientDeviceId": fixture.permission.SenderDeviceID, "requestId": requestID,
			"envelopeId": fmt.Sprintf("%064x", 40), "opaqueBearer": controlBearer, "expiresAtMs": expires,
			"ciphertext": base64.StdEncoding.EncodeToString(page),
		}), http.StatusForbidden, nil)
		var pages struct {
			Items []relayPendingOpaqueFriendEvent `json:"items"`
		}
		pageResponse := requester.post(t, ctx, map[string]any{"op": "pendingOpaqueFriendEvent", "cursor": nil})
		pageBody, pageErr := io.ReadAll(io.LimitReader(pageResponse.Body, 16<<10))
		pageResponse.Body.Close()
		if pageErr != nil || pageResponse.StatusCode != http.StatusOK || json.Unmarshal(pageBody, &pages) != nil {
			t.Fatalf("reverse page index: status=%d bytes=%d error=%v", pageResponse.StatusCode, len(pageBody), pageErr)
		}
		if len(pages.Items) != 16 {
			t.Fatalf("reverse pages: %d", len(pages.Items))
		}
		for _, item := range pages.Items {
			var fetched relayMailboxCiphertextReply
			readRelayAttachmentHTTPTestResponse(t, requester.post(t, ctx, map[string]any{
				"op": "fetchOpaqueFriendEvent", "senderId": recipient, "envelopeId": item.EventID,
			}), http.StatusOK, &fetched)
			if !bytes.Equal(fetched.Ciphertext, page) {
				t.Fatal("reverse page changed")
			}
			pageDigest := sha256.Sum256(page)
			readRelayAttachmentHTTPTestResponse(t, requester.post(t, ctx, map[string]any{
				"op": "ackOpaqueFriendEvent", "senderId": recipient,
				"envelopeId": item.EventID, "digest": hex.EncodeToString(pageDigest[:]),
			}), http.StatusOK, nil)
		}
		var drained struct {
			Items []relayPendingOpaqueFriendEvent `json:"items"`
		}
		readRelayAttachmentHTTPTestResponse(t, requester.post(t, ctx, map[string]any{
			"op": "pendingOpaqueFriendEvent", "cursor": nil}), http.StatusOK, &drained)
		if len(drained.Items) != 0 {
			t.Fatal("ACKed control page remained pending")
		}
	}
	// Identical outer shape, but different opaque bytes standing in for the two
	// independently qualified equal-length native Signal packets.
	if packet == nil {
		packet = bytes.Repeat([]byte{byte(kind[0])}, 512)
	}
	postEvent := map[string]any{"op": "submitOpaqueFriendEvent", "recipientId": recipient,
		"recipientDeviceId": fixture.permission.RecipientDeviceID, "requestId": requestID,
		"envelopeId": eventID, "opaqueBearer": bearer, "expiresAtMs": expires,
		"ciphertext": base64.StdEncoding.EncodeToString(packet)}
	var published struct {
		Sequence string `json:"sequence"`
	}
	eventWire, err := json.Marshal(postEvent)
	if err != nil {
		t.Fatal(err)
	}
	response := requester.post(t, ctx, postEvent)
	eventResponseBytes := response.ContentLength
	readRelayAttachmentHTTPTestResponse(t, response, http.StatusOK, &published)
	if published.Sequence == "" {
		t.Fatal("event publication missing sequence")
	}
	var repeated struct {
		Sequence string `json:"sequence"`
	}
	readRelayAttachmentHTTPTestResponse(t, requester.post(t, ctx, postEvent), http.StatusOK, &repeated)
	if repeated.Sequence != published.Sequence {
		t.Fatal("exact event retry changed broker sequence")
	}
	// The recipient was offline while the event was published. A new
	// authenticated HTTPS connection must see the same durable queue item.
	receiver.connection.Close()
	receiver = open(recipient, fixture.permission.RecipientDeviceID, fixture.recipientSigner.device, receiverScopes)
	defer receiver.connection.Close()
	var pending struct {
		Items []relayPendingOpaqueFriendEvent `json:"items"`
	}
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, map[string]any{
		"op": "pendingOpaqueFriendEvent", "cursor": nil}), http.StatusOK, &pending)
	if len(pending.Items) != 1 || pending.Items[0].EventID != eventID {
		t.Fatalf("pending event = %+v", pending)
	}
	var fetched relayMailboxCiphertextReply
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, map[string]any{
		"op": "fetchOpaqueFriendEvent", "senderId": sender, "envelopeId": eventID,
	}), http.StatusOK, &fetched)
	if !bytes.Equal(fetched.Ciphertext, packet) {
		t.Fatal("fetched event changed bytes")
	}
	digest := sha256.Sum256(packet)
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, map[string]any{
		"op": "ackOpaqueFriendEvent", "senderId": sender, "envelopeId": eventID,
		"digest": hex.EncodeToString(digest[:]),
	}), http.StatusOK, nil)
	var laterEvents struct {
		Items []relayPendingOpaqueFriendEvent `json:"items"`
	}
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, map[string]any{
		"op": "pendingOpaqueFriendEvent", "cursor": nil,
	}), http.StatusOK, &laterEvents)
	if len(laterEvents.Items) != 0 {
		t.Fatalf("event remained pending after transport ACK: %+v", laterEvents)
	}
	if receipt == nil {
		receipt = bytes.Repeat([]byte{byte(kind[0]) + 1}, 512)
	}
	receiptPost := map[string]any{
		"op": "submitOpaqueFriendReceipt", "recipientId": sender,
		"recipientDeviceId": fixture.permission.SenderDeviceID, "requestId": eventID,
		"envelopeId": receiptID, "expiresAtMs": expires,
		"ciphertext": base64.StdEncoding.EncodeToString(receipt),
	}
	receiptWire, err := json.Marshal(receiptPost)
	if err != nil {
		t.Fatal(err)
	}
	response = receiver.post(t, ctx, receiptPost)
	receiptResponseBytes := response.ContentLength
	var receiptPublished struct {
		Sequence string `json:"sequence"`
	}
	readRelayAttachmentHTTPTestResponse(t, response, http.StatusOK, &receiptPublished)
	var receiptRetried struct {
		Sequence string `json:"sequence"`
	}
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, receiptPost), http.StatusOK, &receiptRetried)
	if receiptPublished.Sequence == "" || receiptRetried.Sequence != receiptPublished.Sequence {
		t.Fatal("exact receipt retry changed broker sequence")
	}
	// The sender likewise reconnects after the receiver publishes its E2EE
	// receipt. Reauthentication must not change its pending/fetch/ACK path.
	requester.connection.Close()
	requester = open(sender, fixture.permission.SenderDeviceID, fixture.senderSigner.device, requesterScopes)
	defer requester.connection.Close()
	var pendingReceipts struct {
		Items []relayPendingOpaqueFriendReceipt `json:"items"`
	}
	readRelayAttachmentHTTPTestResponse(t, requester.post(t, ctx, map[string]any{
		"op": "pendingOpaqueFriendReceipt", "cursor": nil}), http.StatusOK, &pendingReceipts)
	if len(pendingReceipts.Items) != 1 || pendingReceipts.Items[0].ReceiptID != receiptID {
		t.Fatalf("pending receipt = %+v", pendingReceipts)
	}
	var fetchedReceipt relayMailboxCiphertextReply
	readRelayAttachmentHTTPTestResponse(t, requester.post(t, ctx, map[string]any{
		"op": "fetchOpaqueFriendReceipt", "senderId": recipient,
		"requestId": eventID, "envelopeId": receiptID,
	}), http.StatusOK, &fetchedReceipt)
	if !bytes.Equal(fetchedReceipt.Ciphertext, receipt) {
		t.Fatal("fetched receipt changed bytes")
	}
	receiptDigest := sha256.Sum256(receipt)
	readRelayAttachmentHTTPTestResponse(t, requester.post(t, ctx, map[string]any{
		"op": "ackOpaqueFriendReceipt", "senderId": recipient,
		"requestId": eventID, "envelopeId": receiptID, "digest": hex.EncodeToString(receiptDigest[:]),
	}), http.StatusOK, nil)
	var laterReceipts struct {
		Items []relayPendingOpaqueFriendReceipt `json:"items"`
	}
	readRelayAttachmentHTTPTestResponse(t, requester.post(t, ctx, map[string]any{
		"op": "pendingOpaqueFriendReceipt", "cursor": nil,
	}), http.StatusOK, &laterReceipts)
	if len(laterReceipts.Items) != 0 {
		t.Fatalf("receipt remained pending after transport ACK: %+v", laterReceipts)
	}
	if control {
		// A previously issued bearer cannot outlive an explicit grant revoke.
		if _, err := publisher.gate.change(ctx, strings.Repeat("9", 64), func(ctx context.Context, tx *sql.Tx) error {
			_, err := relaypolicy.RevokeGrantLineage(ctx, tx, fixture.now, fixture.permission.RecipientGrantID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		controlBearer := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))
		readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, map[string]any{
			"op": "issueOpaqueFriendControlCapability", "recipientId": sender,
			"recipientDeviceId": fixture.permission.SenderDeviceID, "requestId": requestID,
			"opaqueBearer": controlBearer, "expiresAtMs": expires,
		}), http.StatusForbidden, nil)
		readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, map[string]any{
			"op": "submitOpaqueFriendEvent", "recipientId": sender,
			"recipientDeviceId": fixture.permission.SenderDeviceID, "requestId": requestID,
			"envelopeId": fmt.Sprintf("%064x", 50), "opaqueBearer": controlBearer,
			"expiresAtMs": expires, "ciphertext": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 1307)),
		}), http.StatusForbidden, nil)
	}
	return []int{len(packet), len(receipt), len(eventWire), len(receiptWire),
		int(eventResponseBytes), int(receiptResponseBytes), len(published.Sequence),
		len(pending.Items), len(pendingReceipts.Items)}
}
