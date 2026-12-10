//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

type temporarySiblingNativeParty struct {
	signer    testMemberSigner
	proof     relayRosterProof
	actor     relayDirectRoutePairParticipant
	community protectedSessionReceipt
	grant     relayProtectedEnrollmentGrant
}

func confirmTemporarySiblingFixtureOwnDevice(t *testing.T, ctx context.Context, original, sibling *relayAttachmentHTTPTestPeer,
	originalKey, siblingKey ed25519.PrivateKey,
) temporaryOwnDeviceConsentOffer {
	t.Helper()
	first, second := publicKeyID(originalKey.Public().(ed25519.PublicKey)), publicKeyID(siblingKey.Public().(ed25519.PublicKey))
	var offer temporaryOwnDeviceConsentOffer
	readRelayAttachmentHTTPTestResponse(t, original.post(t, ctx,
		map[string]any{"op": "prepareTemporaryOwnDeviceConsent", "peerDeviceId": second}), http.StatusOK, &offer)
	for _, party := range []struct {
		connection  *relayAttachmentHTTPTestPeer
		key         ed25519.PrivateKey
		actor, peer string
		want        string
	}{{original, originalKey, first, second, "waiting"}, {sibling, siblingKey, second, first, "active"}} {
		frame, err := temporaryOwnDeviceConsentFrame(offer.Digest, party.actor)
		if err != nil {
			t.Fatal(err)
		}
		var reply relayTemporaryOwnDeviceConsentReply
		readRelayAttachmentHTTPTestResponse(t, party.connection.post(t, ctx, map[string]any{"op": "confirmTemporaryOwnDeviceConsent",
			"peerDeviceId": party.peer, "digest": offer.Digest, "signature": b64.EncodeToString(ed25519.Sign(party.key, frame))}),
			http.StatusOK, &reply)
		if reply.Status != party.want {
			t.Fatalf("fixture own-device consent = %q, want %q", reply.Status, party.want)
		}
	}
	return offer
}

type siblingNativeWireKey struct {
	sender, recipient, envelope string
}

type siblingNativeVote struct {
	device, predecessor, successor string
	committed                      bool
}

type temporarySiblingNativeTrace struct {
	mu                              sync.Mutex
	active                          bool
	accepted                        map[string]int
	rejected                        map[string]int
	devices                         map[string]string
	sends                           map[siblingNativeWireKey]byte
	submitCounts                    map[siblingNativeWireKey]int
	fetches                         map[siblingNativeWireKey]bool
	acks                            map[siblingNativeWireKey]bool
	prekeys                         int
	dropFirstReceipt                bool
	receiptDropped                  bool
	receiptSender, receiptRecipient string
	reactivationOrder               string
	reactivationReplyDropped        bool
	predecessorSubmitReplyDropped   bool
	predecessorSubmitAttempts       int
	votes                           []siblingNativeVote
	claims                          map[string]relaySignalPreKeyProof
	sendRevisions                   map[siblingNativeWireKey]uint64
}

func newTemporarySiblingNativeTrace() *temporarySiblingNativeTrace {
	return &temporarySiblingNativeTrace{accepted: make(map[string]int), rejected: make(map[string]int),
		devices: make(map[string]string), sends: make(map[siblingNativeWireKey]byte),
		submitCounts: make(map[siblingNativeWireKey]int),
		fetches:      make(map[siblingNativeWireKey]bool), acks: make(map[siblingNativeWireKey]bool),
		claims: make(map[string]relaySignalPreKeyProof), sendRevisions: make(map[siblingNativeWireKey]uint64)}
}

func (trace *temporarySiblingNativeTrace) wrap(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		trace.mu.Lock()
		active := trace.active
		trace.mu.Unlock()
		if !active || request.Method != http.MethodPost || request.URL.Path != relayMailboxHTTPPath {
			handler.ServeHTTP(writer, request)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(request.Body, 65537))
		request.Body.Close()
		if err != nil || len(raw) > 65536 {
			http.Error(writer, "invalid qualification request", http.StatusBadRequest)
			return
		}
		var wire struct {
			Op                string `json:"op"`
			DeviceID          string `json:"deviceId"`
			EnvelopeID        string `json:"envelopeId"`
			SenderDeviceID    string `json:"senderDeviceId"`
			RecipientDeviceID string `json:"recipientDeviceId"`
			Ciphertext        string `json:"ciphertext"`
			Digest            string `json:"digest"`
			AnchorDigest      string `json:"anchorDigest"`
			RouteRevision     uint64 `json:"routeRevision"`
		}
		_ = json.Unmarshal(raw, &wire)
		trace.mu.Lock()
		if wire.Op == "submit" && trace.dropFirstReceipt && !trace.receiptDropped &&
			trace.devices[request.RemoteAddr] == trace.receiptSender && wire.RecipientDeviceID == trace.receiptRecipient {
			trace.receiptDropped = true
			trace.mu.Unlock()
			_ = writeRelayMailboxHTTP(writer, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
			return
		}
		trace.mu.Unlock()
		request.Body = io.NopCloser(bytes.NewReader(raw))
		if trace.reactivationOrder != "" && !trace.dropFirstReceipt && wire.Op == "submit" && len(wire.Ciphertext) >= 4 {
			head, decodeErr := base64.StdEncoding.DecodeString(wire.Ciphertext[:4])
			trace.mu.Lock()
			device := trace.devices[request.RemoteAddr]
			predecessorWhisper := decodeErr == nil && len(head) > 0 && head[0] == 2 &&
				device == trace.receiptRecipient && wire.RecipientDeviceID == trace.receiptSender
			if predecessorWhisper {
				trace.predecessorSubmitAttempts++
			}
			oldWhisper := predecessorWhisper && !trace.predecessorSubmitReplyDropped
			trace.mu.Unlock()
			if oldWhisper {
				// The real Go handler commits the predecessor ciphertext. Lose only
				// its HTTP reply; the sender must retain an uncertain outcome.
				actual := &bufferedSiblingNativeResponse{ResponseRecorder: httptest.NewRecorder(), downstream: writer}
				handler.ServeHTTP(actual, request)
				if actual.Code == http.StatusOK {
					key := siblingNativeWireKey{device, wire.RecipientDeviceID, wire.EnvelopeID}
					trace.mu.Lock()
					trace.predecessorSubmitReplyDropped = true
					trace.accepted[wire.Op]++
					trace.sends[key] = head[0]
					trace.submitCounts[key]++
					trace.sendRevisions[key] = wire.RouteRevision
					trace.mu.Unlock()
					_ = writeRelayMailboxHTTP(writer, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
					return
				}
				for name, values := range actual.Header() {
					writer.Header()[name] = values
				}
				writer.WriteHeader(actual.Code)
				_, _ = writer.Write(actual.Body.Bytes())
				return
			}
		}
		if trace.reactivationOrder != "" && wire.Op == "confirmTemporarySiblingReactivation" {
			// Run the actual handler and persist its result before simulating a
			// lost committed response. The client must recover from Relay state.
			actual := &bufferedSiblingNativeResponse{ResponseRecorder: httptest.NewRecorder(), downstream: writer}
			handler.ServeHTTP(actual, request)
			var reply struct{ Committed bool }
			if actual.Code == http.StatusOK && json.Unmarshal(actual.Body.Bytes(), &reply) == nil {
				trace.mu.Lock()
				device := trace.devices[request.RemoteAddr]
				trace.votes = append(trace.votes, siblingNativeVote{device, wire.AnchorDigest, wire.Digest, reply.Committed})
				drop := reply.Committed && !trace.reactivationReplyDropped
				trace.reactivationReplyDropped = trace.reactivationReplyDropped || drop
				trace.mu.Unlock()
				if drop {
					_ = writeRelayMailboxHTTP(writer, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
					return
				}
			} else {
				trace.mu.Lock()
				trace.rejected[fmt.Sprintf("%s/%d", wire.Op, actual.Code)]++
				trace.mu.Unlock()
			}
			for name, values := range actual.Header() {
				writer.Header()[name] = values
			}
			writer.WriteHeader(actual.Code)
			_, _ = writer.Write(actual.Body.Bytes())
			return
		}
		response := &temporarySiblingNativeResponse{ResponseWriter: writer, capture: wire.Op == "claimConsentPreKey"}
		handler.ServeHTTP(response, request)
		trace.mu.Lock()
		defer trace.mu.Unlock()
		if response.status != http.StatusOK {
			trace.rejected[fmt.Sprintf("%s/%d", wire.Op, response.status)]++
			return
		}
		trace.accepted[wire.Op]++
		device := trace.devices[request.RemoteAddr]
		switch wire.Op {
		case "begin":
			trace.devices[request.RemoteAddr] = wire.DeviceID
		case "claimConsentPreKey":
			var reply relayConsentPreKeyReply
			if json.Unmarshal(response.body.Bytes(), &reply) == nil && reply.Proof != nil {
				trace.prekeys++
				trace.claims[wire.Digest] = *reply.Proof
			}
		case "submit":
			if device != "" && len(wire.Ciphertext) >= 4 {
				head, err := base64.StdEncoding.DecodeString(wire.Ciphertext[:4])
				if err == nil && len(head) > 0 {
					key := siblingNativeWireKey{device, wire.RecipientDeviceID, wire.EnvelopeID}
					trace.sends[key] = head[0]
					trace.submitCounts[key]++
					trace.sendRevisions[key] = wire.RouteRevision
				}
			}
		case "fetch":
			trace.fetches[siblingNativeWireKey{wire.SenderDeviceID, device, wire.EnvelopeID}] = true
		case "acknowledge":
			trace.acks[siblingNativeWireKey{wire.SenderDeviceID, device, wire.EnvelopeID}] = true
		}
	})
}

type bufferedSiblingNativeResponse struct {
	*httptest.ResponseRecorder
	downstream http.ResponseWriter
}

func (response *bufferedSiblingNativeResponse) Unwrap() http.ResponseWriter {
	return response.downstream
}

type temporarySiblingNativeResponse struct {
	http.ResponseWriter
	status  int
	capture bool
	body    bytes.Buffer
}

func (response *temporarySiblingNativeResponse) Unwrap() http.ResponseWriter {
	return response.ResponseWriter
}

func (response *temporarySiblingNativeResponse) WriteHeader(status int) {
	if response.status == 0 {
		response.status = status
	}
	response.ResponseWriter.WriteHeader(status)
}

func (response *temporarySiblingNativeResponse) Write(data []byte) (int, error) {
	if response.status == 0 {
		response.status = http.StatusOK
	}
	if response.capture && response.body.Len()+len(data) <= 8192 {
		response.body.Write(data)
	}
	return response.ResponseWriter.Write(data)
}

func runTemporarySiblingNativeHTTPS(t *testing.T, ctx context.Context, electron, dialOrigin string, certificate tls.Certificate,
	fingerprint string, ready protectedSelfhostReady, relay *relayMailboxHTTPHandler, anchor string, anchorStatus relayDirectConsentHTTPStatus,
	ownApproval temporaryOwnDeviceConsentOffer, parties [3]temporarySiblingNativeParty, trace *temporarySiblingNativeTrace,
) {
	t.Helper()
	dial, err := url.Parse(dialOrigin)
	if err != nil || dial.Scheme != "https" || dial.Hostname() != "127.0.0.1" || dial.Port() == "" {
		t.Fatal("temporary sibling qualification must dial only a pinned loopback listener")
	}
	gate := relay.mailbox.gate
	scope := gate.authority.scope
	retained, original, sibling := parties[0], parties[1], parties[2]
	if retained.community.ProfileID == original.community.ProfileID || original.community.ProfileID != sibling.community.ProfileID ||
		original.community.DeviceID == sibling.community.DeviceID || retained.actor.Device.ProfileID == original.actor.Device.ProfileID ||
		original.actor.Device.ProfileID != sibling.actor.Device.ProfileID {
		t.Fatal("fixture requires two independently verified Community profiles and two Paw devices on one of them")
	}
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		for _, party := range parties {
			witness, err := gate.runtime.store.requireRelayTemporaryEnrollment(ctx, tx, scope, party.actor, gate.clock())
			if err != nil || witness.CommunityDeviceID != party.community.DeviceID {
				return errors.New("native fixture lacks an exact independently admitted Community device")
			}
			if _, err := readRelaySignalIdentity(ctx, tx, scope, party.actor.Device.ProfileID, party.actor.Device.DeviceID); !errors.Is(err, sql.ErrNoRows) {
				return errors.New("native fixture has pre-existing Signal identity publication")
			}
		}
		installed, err := loadDirectRoutePair(ctx, tx, scope, directRoutePairAddresses(retained.actor.Device, sibling.actor.Device))
		if err != nil || installed[0].Revision != 0 || installed[1].Revision != 0 {
			return errors.New("native fixture supplied the sibling route before the native consent")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	encodeParty := func(party temporarySiblingNativeParty) map[string]any {
		return map[string]any{"rootSeed": hex.EncodeToString(party.signer.root.Seed()), "deviceSeed": hex.EncodeToString(party.signer.device.Seed()),
			"profileId": party.actor.Device.ProfileID, "deviceId": party.actor.Device.DeviceID,
			"roster": party.proof, "rosterHead": party.actor.RosterHead, "grantId": party.grant.GrantID, "expiresAtMs": party.grant.ExpiresAtMS,
			"communityDeviceId": party.community.DeviceID, "communityProfileId": party.community.ProfileID}
	}
	manifest, err := json.Marshal(map[string]any{
		"dialOrigin": dialOrigin, "origin": "https://10.12.13.14:" + dial.Port(),
		"certPem":        string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})),
		"tlsFingerprint": fingerprint, "serverId": ready.ServerID, "cutoverDigest": ready.CutoverDigest, "anchorDigest": ready.AnchorDigest,
		"relayId": scope.RelayID, "generationId": scope.GenerationID, "nowMs": gate.clock().UnixMilli(),
		"retained": encodeParty(parties[0]), "original": encodeParty(parties[1]), "sibling": encodeParty(parties[2]),
		"directAnchorDigest": anchor, "directAnchorStatus": anchorStatus,
		"reactivationOrder": trace.reactivationOrder,
		"ownDeviceApproval": map[string]any{"digest": ownApproval.Digest, "rosterHead": ownApproval.RosterHead,
			"permissionRevisions": ownApproval.PermissionRevisions, "permissionExpiresAtMs": ownApproval.PermissionExpiresMS},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(manifest)
	script, err := filepath.Abs("../client/windows/tests/dm-temporary-sibling-text-native.cjs")
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, electron, script)
	command.Stdin = bytes.NewReader(manifest)
	trace.mu.Lock()
	trace.dropFirstReceipt = os.Getenv("PAWTALK_QUALIFY_TEMPORARY_SIBLING_RECEIPT_RECOVERY") == "1"
	trace.receiptSender = sibling.actor.Device.DeviceID
	trace.receiptRecipient = retained.actor.Device.DeviceID
	trace.active = true
	trace.mu.Unlock()
	output, err := command.CombinedOutput()
	trace.mu.Lock()
	defer trace.mu.Unlock()
	if err != nil {
		t.Fatalf("native temporary sibling text: %v, accepted=%v rejected=%v prekey claims=%d\n%s",
			err, trace.accepted, trace.rejected, trace.prekeys, output)
	}
	contactID, originalID, siblingID := retained.actor.Device.DeviceID, original.actor.Device.DeviceID, sibling.actor.Device.DeviceID
	if trace.reactivationOrder != "" {
		assertTemporarySiblingNativeReactivation(t, contactID, siblingID, trace)
		t.Logf("Electron verified a new temporary sibling route over pinned HTTPS after losing the committed response; accepted=%v\n%s",
			trace.accepted, output)
		return
	}
	var forward, subsequent, reverse, originalCount, originalReceipts int
	const signalWhisperType = 2
	const signalPreKeyType = 3
	for packet, kind := range trace.sends {
		if !trace.fetches[packet] {
			continue
		}
		isRecoveryPacket := trace.dropFirstReceipt && packet.sender == contactID && packet.recipient == siblingID && kind == signalPreKeyType
		if !trace.acks[packet] && !isRecoveryPacket {
			continue
		}
		if packet.sender == contactID && packet.recipient == siblingID {
			switch kind {
			case signalPreKeyType:
				forward++
			case signalWhisperType:
				subsequent++
			}
		}
		if packet.sender == siblingID && packet.recipient == contactID && kind == signalWhisperType {
			reverse++
		}
		if packet.sender == contactID && packet.recipient == originalID && kind == signalWhisperType {
			originalCount++
		}
		if packet.sender == originalID && packet.recipient == contactID && kind == signalWhisperType {
			originalReceipts++
		}
	}
	expectedReverse := 2
	if trace.dropFirstReceipt {
		expectedReverse = 1
		if !trace.receiptDropped || trace.accepted["publishConsentReceipt"] != 1 || trace.accepted["getConsentReceipt"] != 1 {
			t.Errorf("missing actual temporary receipt recovery: dropped=%t accepted=%v", trace.receiptDropped, trace.accepted)
		}
	}
	if trace.accepted["requestSiblingConsent"] == 0 || trace.accepted["acceptSiblingConsent"] == 0 ||
		trace.accepted["confirmDirectConsent"] < 2 || trace.prekeys == 0 || forward != 1 || subsequent < 1 ||
		reverse != expectedReverse || originalCount < 2 || originalReceipts < 2 {
		t.Errorf("temporary sibling native evidence incomplete: accepted=%v rejected=%v prekey claims=%d P2=%d+%d receipts=%d P1=%d receipts=%d",
			trace.accepted, trace.rejected, trace.prekeys, forward, subsequent, reverse, originalCount, originalReceipts)
	}
	if trace.accepted["invalidateDirectConsent"] != 2 || trace.accepted["acknowledgeOwnDeviceSync"] < 4 {
		t.Errorf("native closure did not settle on both temporary contacts: revocations=%d own-device acknowledgements=%d",
			trace.accepted["invalidateDirectConsent"], trace.accepted["acknowledgeOwnDeviceSync"])
	}
	t.Logf("temporary Relay observed acknowledged packets: C→P2 PreKey=%d Whisper=%d, P2→C receipt=%d, C→P1 Whisper=%d, P1→C receipt=%d; prekeys=%d; accepted=%v\n%s",
		forward, subsequent, reverse, originalCount, originalReceipts, trace.prekeys, trace.accepted, output)
}

func assertTemporarySiblingNativeReactivation(t *testing.T, contactID, siblingID string, trace *temporarySiblingNativeTrace) {
	t.Helper()
	predecessorReplyLost := trace.predecessorSubmitReplyDropped && trace.predecessorSubmitAttempts == 1
	recipientReceiptLost := trace.dropFirstReceipt && trace.receiptDropped &&
		!trace.predecessorSubmitReplyDropped && trace.predecessorSubmitAttempts == 0
	if !trace.reactivationReplyDropped || !(predecessorReplyLost || recipientReceiptLost) || len(trace.votes) < 2 {
		t.Fatalf("missing a committed vote followed by response loss: %+v", trace.votes)
	}
	first, second := trace.votes[0], trace.votes[1]
	firstVoter, secondVoter := contactID, siblingID
	if trace.reactivationOrder == "sibling-first" {
		firstVoter, secondVoter = secondVoter, firstVoter
	}
	if first.device != firstVoter || first.committed || second.device != secondVoter || !second.committed ||
		first.predecessor != second.predecessor || first.successor != second.successor || first.predecessor == first.successor {
		t.Fatal("two distinct devices must confirm the same exact successor before it becomes active")
	}
	previous, next := trace.claims[first.predecessor], trace.claims[first.successor]
	if previous.DeviceID != siblingID || next.DeviceID != siblingID || previous.Classification != "ordinary" ||
		next.Classification != "ordinary" || previous.ECPreKeyID == next.ECPreKeyID || previous.PQPreKeyID == next.PQPreKeyID {
		t.Fatal("successor did not claim a fresh ordinary EC/PQ pair for the exact peer")
	}
	var low, high uint64
	var forward, reverse, predecessorWhisper, unackedForward int
	var unackedRevision uint64
	for packet, kind := range trace.sends {
		switch {
		case packet.sender == contactID && packet.recipient == siblingID:
			if kind == 2 {
				if trace.submitCounts[packet] != 1 || trace.fetches[packet] || trace.acks[packet] {
					t.Fatal("the accepted predecessor packet was retried, fetched, or acknowledged")
				}
				predecessorWhisper++
				continue
			}
			if kind != 3 || trace.submitCounts[packet] != 1 || !trace.fetches[packet] ||
				(!trace.acks[packet] && !recipientReceiptLost) {
				t.Fatal("an old prepared packet was forwarded, or a fresh PreKey message failed to settle")
			}
			revision := trace.sendRevisions[packet]
			if !trace.acks[packet] {
				unackedForward++
				unackedRevision = revision
			}
			if forward == 0 || revision < low {
				low = revision
			}
			if revision > high {
				high = revision
			}
			forward++
		case packet.sender == siblingID && packet.recipient == contactID:
			if kind == 2 && trace.fetches[packet] && trace.acks[packet] {
				reverse++
			}
		}
	}
	wantReverse, wantPredecessor := 2, 1
	if recipientReceiptLost {
		wantReverse, wantPredecessor = 1, 0
	}
	if forward != 2 || reverse != wantReverse || predecessorWhisper != wantPredecessor || low == 0 || high != low+1 ||
		(recipientReceiptLost && (unackedForward != 1 || unackedRevision != low)) || (!recipientReceiptLost && unackedForward != 0) {
		t.Fatalf("unexpected predecessor and successor delivery trace; old=%d forward=%d reverse=%d unacked=%d revisions=%d,%d",
			predecessorWhisper, forward, reverse, unackedForward, low, high)
	}
}
