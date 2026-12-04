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
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type ownDeviceRelayTestFixture struct {
	base                               *managedAttachmentTestFixture
	mailbox                            relayDeviceMailbox
	permission                         relayOwnDevicePermission
	root, writer, replica, other, peer ed25519.PrivateKey
	proof                              relayRosterProof
	peerProfile                        string
}

func newOwnDeviceRelayTestFixture(t *testing.T, ctx context.Context, maxSessions int) ownDeviceRelayTestFixture {
	return newOwnDeviceRelayFixture(t, ctx, maxSessions, true)
}

func newOwnDeviceRelayFixture(t *testing.T, ctx context.Context, maxSessions int, seedLegacyPermission bool) ownDeviceRelayTestFixture {
	t.Helper()
	fixture := newRelayRosterTestFixture(t)
	fixture.now = time.Now().UTC().Truncate(time.Millisecond)
	fixture.limits.MaxActive = maxSessions
	fixture.limits.ChallengeTTL = 10 * time.Second
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 32}
	host := directConsentHostFixture{confirmed: testRelayAuthorityGenesis(t, fixture, authority)}
	root, writer := newTestMemberSigner(51).root, newTestMemberSigner(51).device
	replica, other := newTestMemberSigner(52).device, newTestMemberSigner(53).device
	peer := newTestMemberSigner(54)
	proof := signTestRelayRoster(t, root, writer, verifiedRelayRoster{}, fixture.now, replica, other)
	peerProof := signTestRelayRoster(t, peer.root, peer.device, verifiedRelayRoster{}, fixture.now)
	ownHead, peerHead := verifiedTestRelayRoster(t, proof), verifiedTestRelayRoster(t, peerProof)
	permission := relayOwnDevicePermission{ProfileID: ownHead.profileID, SenderDevice: proof.Approval.WriterDevice,
		RecipientDevice: publicKeyID(replica.Public().(ed25519.PublicKey)), RosterHead: ownHead.head, GrantID: "own-profile",
		Revision: 1, ExpiresMS: fixture.now.Add(2 * time.Minute).UnixMilli()}
	runtime := fixture.runtime(t, relayRosterSessionAuthority(func(_ context.Context, _ membershipIdentityQuery,
		scope relaypolicy.FriendCodeScope, claim relaySessionClaim, required relayRequestScope, now time.Time) (relayRosterSessionWindow, error) {
		grant := permission.GrantID
		if claim.ProfileID == peerHead.profileID {
			grant = "direct-peer"
		}
		return relayRosterSessionWindow{Scope: scope, Head: claim.RosterHead, GrantID: grant,
			Allowed: relayDirectSend | relayDirectReceive, ExpiresMS: now.Add(time.Minute).UnixMilli()}, nil
	}))
	_, _, secret, _ := relayHostObservationFixture()
	gate := &relayAuthorityGate{authority: authority, runtime: runtime, project: "pawtalk-012345abcdef", secret: secret,
		clock: func() time.Time { return fixture.now },
		observe: func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			if request.Head != host.confirmed {
				return relayHostObservationResponse{}, errRelayHostObservationDenied
			}
			return validRelayHostTestResponse(t, secret, request), nil
		},
		transition: func(_ context.Context, request relayHostTransitionRequest) (relayHostObservationResponse, error) {
			if request.Predecessor != host.confirmed {
				return relayHostObservationResponse{}, errRelayHostObservationDenied
			}
			switch request.Action {
			case relayHostPrepare:
				host.prepared = request.Successor
			case relayHostFinalize:
				if host.prepared != request.Successor {
					return relayHostObservationResponse{}, errRelayHostObservationDenied
				}
				host.confirmed, host.prepared = request.Successor, relayHostAuthorityHead{}
			default:
				return relayHostObservationResponse{}, errRelayHostObservationDenied
			}
			mac, err := request.mac(secret, relayHostTransitionResponseDomain)
			return relayHostObservationResponse{MAC: hex.EncodeToString(mac)}, err
		}}
	// Keep the gate and the session clock on the same test timestamp. A real
	// local TLS client can still enforce the independently bounded expiry.
	stream, err := relaypolicy.DeviceMailboxBrokerStreamID(fixture.scope)
	if err != nil {
		t.Fatal(err)
	}
	budget := relaypolicy.DeviceMailboxBrokerBudget{StreamID: stream, MaxRecords: 64, MaxBytes: 256 << 10,
		PayloadOverheadBytes: relayBrokerMinPayloadCharge, MarkerBytes: relayBrokerMinMarkerCharge}
	broker, err := openEmbeddedRelayBroker(ctx, t.TempDir(), fixture.scope, budget, 4096, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(broker.Close)
	if _, err := gate.change(ctx, strings.Repeat("b", 64), func(ctx context.Context, tx *sql.Tx) error {
		for _, entry := range []struct {
			profile, grant string
			proof          relayRosterProof
		}{
			{permission.ProfileID, permission.GrantID, proof}, {peerHead.profileID, "direct-peer", peerProof},
		} {
			if err := relaypolicy.IssueGrant(ctx, tx, fixture.now, testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4}),
				relaypolicy.GrantRequest{ID: entry.grant, ProfileID: entry.profile, Source: relaypolicy.OperatorGrant,
					ExpiresAt: fixture.now.Add(time.Hour)}); err != nil {
				return err
			}
			_, err := observeRelayRoster(ctx, tx, fixture.scope, entry.profile, fixture.now, 15*time.Minute, 4, entry.proof,
				func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
					return nil
				})
			if err != nil {
				return err
			}
		}
		if seedLegacyPermission {
			if err := storeRelayOwnDevicePermission(ctx, tx, fixture.scope, fixture.now, 0, permission); err != nil {
				return err
			}
		}
		if err := storeRelayDirectRoute(ctx, tx, fixture.scope, fixture.now, 0, relayDirectRoutePermission{
			SenderID: permission.ProfileID, SenderDeviceID: permission.SenderDevice,
			RecipientID: peerHead.profileID, RecipientDeviceID: peerProof.Approval.WriterDevice,
			SenderGrantID: permission.GrantID, RecipientGrantID: "direct-peer", Revision: 1, ExpiresAtMS: permission.ExpiresMS,
		}); err != nil {
			return err
		}
		return relaypolicy.ProvisionDeviceMailboxBrokerBudget(ctx, tx, fixture.scope, budget)
	}); err != nil {
		t.Fatal(err)
	}
	base := &managedAttachmentTestFixture{relaySessionTestFixture: fixture, gate: gate}
	return ownDeviceRelayTestFixture{base: base, permission: permission, root: root, writer: writer,
		replica: replica, other: other, peer: peer.device, proof: proof, peerProfile: peerHead.profileID,
		mailbox: relayDeviceMailbox{gate: gate, broker: broker, authorize: authorizeStoredRelayDirectRoute, maxTTL: time.Minute,
			limits: relaypolicy.FriendRequestQueueLimits{DeviceBrokerBudget: &budget, MaxEnvelopeBytes: 4096,
				MaxReservations: 32, MaxReservedBytes: 64 << 10}}}
}

func TestRelayOwnDeviceSyncDefaultOff(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	fixture := newOwnDeviceRelayTestFixture(t, ctx, 20)
	permission := fixture.permission
	peer := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(fixture.mailbox, 8))(ctx)
	readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, map[string]any{
		"op": "begin", "profileId": permission.ProfileID, "deviceId": permission.SenderDevice,
		"rosterHead": permission.RosterHead, "scopes": relayOwnDeviceSend,
	}), http.StatusForbidden, nil)
}

func TestRelayOwnDeviceSyncHTTPSAdmissionReplayAndIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	fixture := newOwnDeviceRelayTestFixture(t, ctx, 20)
	permission, gate := fixture.permission, fixture.base.gate
	if err := gate.ensureGrantActivitySchema(ctx); err != nil {
		t.Fatal(err)
	}
	gate.grantActivity = &relayGrantActivityBuffer{limit: gate.authority.maxRows,
		pending: make(map[relayGrantActivityKey]relaypolicy.GrantActivity)}
	gate.runtime.ownDeviceSync = true
	fixture.mailbox.signalPreKeys = &relaySignalPreKeyPolicy{maxTotal: 8, maxPerDevice: 4}
	handler := newRelayMailboxHTTPHandler(fixture.mailbox, 8)
	begin := func(peer *relayAttachmentHTTPTestPeer, device, head string, scopes relayRequestScope, profile string) {
		t.Helper()
		readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, map[string]any{
			"op": "begin", "profileId": profile, "deviceId": device, "rosterHead": head, "scopes": scopes,
		}), http.StatusForbidden, nil)
	}
	dial := startRelayAttachmentHTTPTestServer(t, handler)
	begin(dial(ctx), permission.SenderDevice, permission.RosterHead, relayOwnDeviceSend|relayDirectSend, permission.ProfileID)
	begin(dial(ctx), permission.SenderDevice, permission.RosterHead, relayOwnDeviceSend|relayOwnDeviceReceive, permission.ProfileID)
	begin(dial(ctx), permission.RecipientDevice, permission.RosterHead, relayOwnDeviceSend, permission.ProfileID)
	begin(dial(ctx), publicKeyID(fixture.other.Public().(ed25519.PublicKey)), permission.RosterHead, relayOwnDeviceReceive, permission.ProfileID)
	begin(dial(ctx), permission.SenderDevice, strings.Repeat("f", 64), relayOwnDeviceSend, permission.ProfileID)
	open := func(key ed25519.PrivateKey, profile string, scope relayRequestScope, want string) *relayAttachmentHTTPTestPeer {
		t.Helper()
		connection := dial(ctx)
		headers := signInRelayAttachmentHTTPTestPeer(t, ctx, connection, fixture.base, profile,
			publicKeyID(key.Public().(ed25519.PublicKey)), scope, key, "")
		if headers.Get("PawTalk-Own-Device-Sync") != want || headers.Get("PawTalk-Own-Device-PreKey") != want {
			t.Fatal("incorrect own-device capability exposure")
		}
		return connection
	}
	sender := open(fixture.writer, permission.ProfileID, relayOwnDeviceSend, "1")
	receiver := open(fixture.replica, permission.ProfileID, relayOwnDeviceReceive, "1")
	direct := open(fixture.writer, permission.ProfileID, relayDirectSend, "")
	directReceiver := open(fixture.replica, permission.ProfileID, relayDirectReceive, "")
	lookup := func(role relayRequestScope, sender, recipient string) map[string]any {
		return map[string]any{"op": "lookupOwnDeviceSync", "scopes": role, "senderDeviceId": sender, "recipientDeviceId": recipient}
	}
	fromWriter := lookup(relayOwnDeviceSend, permission.SenderDevice, permission.RecipientDevice)
	fromReplica := lookup(relayOwnDeviceReceive, permission.SenderDevice, permission.RecipientDevice)
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, fromWriter), http.StatusForbidden, nil)
	publish := func(connection *relayAttachmentHTTPTestPeer, key ed25519.PrivateKey, scopes relayRequestScope, value byte, status int) string {
		t.Helper()
		signal := base64.RawURLEncoding.EncodeToString(append([]byte{5}, bytes.Repeat([]byte{value}, 32)...))
		device := publicKeyID(key.Public().(ed25519.PublicKey))
		frame, err := signatureFrame(relaySignalIdentityDomain, "1", permission.ProfileID, device, permission.RosterHead, signal)
		if err != nil {
			t.Fatal(err)
		}
		readRelayAttachmentHTTPTestResponse(t, connection.post(t, ctx, map[string]any{
			"op": "publishOwnDeviceSyncIdentity", "scopes": scopes, "rosterHead": permission.RosterHead,
			"signalPublicKey": signal, "signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, frame)),
		}), status, nil)
		return signal
	}
	publish(receiver, fixture.replica, relayOwnDeviceSend, 7, http.StatusForbidden)
	publish(direct, fixture.writer, relayOwnDeviceSend, 6, http.StatusForbidden)
	writerSignal := publish(sender, fixture.writer, relayOwnDeviceSend, 6, http.StatusOK)
	replicaSignal := publish(receiver, fixture.replica, relayOwnDeviceReceive, 7, http.StatusOK)
	publish(receiver, fixture.replica, relayOwnDeviceReceive, 8, http.StatusForbidden)
	for _, check := range []struct {
		connection *relayAttachmentHTTPTestPeer
		request    map[string]any
		peer, key  string
	}{
		{sender, fromWriter, permission.RecipientDevice, replicaSignal},
		{receiver, fromReplica, permission.SenderDevice, writerSignal},
	} {
		var observed relayOwnDeviceSyncAuthorityReply
		readRelayAttachmentHTTPTestResponse(t, check.connection.post(t, ctx, check.request), http.StatusOK, &observed)
		if observed.RouteRevision != permission.Revision || observed.ExpiresAtMS != permission.ExpiresMS ||
			observed.RosterHead != permission.RosterHead || observed.PeerSignalProof.ProfileID != permission.ProfileID ||
			observed.PeerSignalProof.DeviceID != check.peer || observed.PeerSignalProof.SignalPublicKey != check.key {
			t.Fatalf("lookup did not return the exact active direction and peer")
		}
	}
	t.Run("terminal lookup returns its reply before releasing only its own session", func(t *testing.T) {
		terminal := open(fixture.replica, permission.ProfileID, relayOwnDeviceReceive, "1")
		binding, err := relayConnectionBinding(terminal.connection)
		if err != nil || !gate.runtime.ownDeviceCredential(terminal.credential, binding) {
			t.Fatalf("terminal session did not open: %v", err)
		}
		body, err := json.Marshal(fromReplica)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, terminal.endpoint, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Close = true
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+terminal.credential)
		if err := request.Write(terminal.connection); err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(terminal.reader, request)
		if err != nil {
			t.Fatal(err)
		}
		if !response.Close {
			t.Fatal("terminal lookup response did not close the dedicated connection")
		}
		var observed relayOwnDeviceSyncAuthorityReply
		readRelayAttachmentHTTPTestResponse(t, response, http.StatusOK, &observed)
		if observed.RouteRevision != permission.Revision || observed.PeerSignalProof.SignalPublicKey != writerSignal {
			t.Fatal("terminal lookup did not return the exact peer permission")
		}
		if _, err := terminal.reader.Peek(1); err != io.EOF {
			t.Fatalf("terminal connection did not reach EOF: %v", err)
		}
		if gate.runtime.ownDeviceCredential(terminal.credential, binding) {
			t.Fatal("terminal lookup kept its TLS-bound credential active")
		}
		readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, fromReplica), http.StatusOK, nil)
	})
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, fromWriter), http.StatusForbidden, nil)
	readRelayAttachmentHTTPTestResponse(t, direct.post(t, ctx, fromWriter), http.StatusForbidden, nil)
	other := publicKeyID(fixture.other.Public().(ed25519.PublicKey))
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, lookup(relayOwnDeviceSend, permission.SenderDevice, other)), http.StatusForbidden, nil)
	claim := func(connection *relayAttachmentHTTPTestPeer, recipient, attempt string, revision int64, expected int) *relaySignalPreKeyProof {
		t.Helper()
		var result struct {
			Proof *relaySignalPreKeyProof `json:"proof"`
		}
		readRelayAttachmentHTTPTestResponse(t, connection.post(t, ctx, map[string]any{
			"op": "claimOwnDeviceSyncPreKey", "senderDeviceId": permission.SenderDevice, "recipientDeviceId": recipient,
			"routeRevision": revision, "attemptId": attempt,
		}), expected, &result)
		return result.Proof
	}
	attempt := strings.Repeat("a", 64)
	if claim(sender, permission.RecipientDevice, attempt, permission.Revision, http.StatusOK) != nil {
		t.Fatal("empty ordinary pool must return no fallback")
	}
	signalSig := b64.EncodeToString(bytes.Repeat([]byte{7}, 64))
	proof := relaySignalPreKeyProof{Version: 1, RelayID: fixture.base.scope.RelayID, GenerationID: fixture.base.scope.GenerationID,
		ProfileID: permission.ProfileID, DeviceID: permission.RecipientDevice, RosterHead: permission.RosterHead,
		ExpiresAtMS: fixture.base.now.Add(12 * time.Second).UnixMilli(), RegistrationID: 7, SignalPublicKey: replicaSignal,
		SignedPreKeyID: 7, SignedPreKeyPublic: replicaSignal, SignedPreKeySignature: signalSig,
		ECPreKeyID: 8, ECPreKeyPublic: replicaSignal, PQPreKeyID: 17,
		PQPreKeyPublic: b64.EncodeToString(append([]byte{8}, bytes.Repeat([]byte{7}, 1568)...)), PQPreKeySignature: signalSig,
		Classification: "ordinary",
	}
	frame, err := relaySignalPreKeyFrame(proof)
	if err != nil {
		t.Fatal(err)
	}
	proof.Signature = b64.EncodeToString(ed25519.Sign(fixture.replica, frame))
	publishPreKey := map[string]any{"op": "publishOwnDeviceSyncPreKey", "proof": proof}
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, publishPreKey), http.StatusForbidden, nil)
	readRelayAttachmentHTTPTestResponse(t, directReceiver.post(t, ctx, publishPreKey), http.StatusForbidden, nil)
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, publishPreKey), http.StatusOK, nil)
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, publishPreKey), http.StatusOK, nil)
	claim(receiver, permission.RecipientDevice, attempt, permission.Revision, http.StatusForbidden)
	claim(direct, permission.RecipientDevice, attempt, permission.Revision, http.StatusForbidden)
	claim(sender, other, attempt, permission.Revision, http.StatusForbidden)
	claim(sender, permission.RecipientDevice, attempt, permission.Revision+1, http.StatusForbidden)
	fence := gate.runtime.store.relayEffectFence()
	fence.Lock()
	start := fixture.base.now
	gate.grantInactivity = &relayGrantInactivity{
		policy:   relayGrantInactivityPolicy{idle: time.Millisecond, drain: time.Minute},
		coverage: relayInactivityCoverage{sinceMS: start.UnixMilli(), atMS: start.UnixMilli()},
	}
	fixture.base.now = start.Add(time.Millisecond)
	fence.Unlock()
	claim(sender, permission.RecipientDevice, attempt, permission.Revision, http.StatusServiceUnavailable)
	// A signed connection by this profile itself clears the exact shared
	// grant's soft drain, even before the activity has been flushed.
	open(fixture.writer, permission.ProfileID, relayOwnDeviceSend, "1")
	for i := 0; i < 2; i++ {
		result := claim(sender, permission.RecipientDevice, attempt, permission.Revision, http.StatusOK)
		if result == nil || *result != proof {
			t.Fatalf("claim %d did not return the exact published proof", i)
		}
	}
	claim(sender, permission.RecipientDevice, strings.Repeat("e", 64), permission.Revision, http.StatusForbidden)
	const body = "same-profile-only"
	id := strings.Repeat("c", 64)
	expires := fixture.base.now.Add(30 * time.Second).UnixMilli()
	submit := func(op, profile, device, value string, revision int64, connection *relayAttachmentHTTPTestPeer, status int) string {
		t.Helper()
		var result struct {
			Sequence string `json:"sequence"`
		}
		readRelayAttachmentHTTPTestResponse(t, connection.post(t, ctx, map[string]any{
			"op": op, "recipientId": profile, "recipientDeviceId": device, "envelopeId": id, "routeRevision": revision,
			"expiresAtMs": expires, "ciphertext": base64.StdEncoding.EncodeToString([]byte(value)),
		}), status, &result)
		return result.Sequence
	}
	submit("submitOwnDeviceSync", fixture.peerProfile, permission.RecipientDevice, body, 1, sender, http.StatusForbidden)
	submit("submitOwnDeviceSync", permission.ProfileID, permission.SenderDevice, body, 1, sender, http.StatusForbidden)
	submit("submitOwnDeviceSync", permission.ProfileID, permission.RecipientDevice, body, 2, sender, http.StatusForbidden)
	submit("submitOwnDeviceSync", permission.ProfileID, permission.RecipientDevice, body, 1, direct, http.StatusForbidden)
	submit("submit", fixture.peerProfile, publicKeyID(fixture.peer.Public().(ed25519.PublicKey)), body, 1, sender, http.StatusForbidden)
	ownSequence := submit("submitOwnDeviceSync", permission.ProfileID, permission.RecipientDevice, body, 1, sender, http.StatusOK)
	if ownSequence == "" || ownSequence != submit("submitOwnDeviceSync", permission.ProfileID, permission.RecipientDevice, body, 1, sender, http.StatusOK) {
		t.Fatal("lost reply would reserve a second Relay message")
	}
	submit("submitOwnDeviceSync", permission.ProfileID, permission.RecipientDevice, body+"!", 1, sender, http.StatusForbidden)
	open(fixture.peer, fixture.peerProfile, relayDirectReceive, "")
	otherSequence := submit("submit", fixture.peerProfile, publicKeyID(fixture.peer.Public().(ed25519.PublicKey)), "direct only", 1, direct, http.StatusOK)
	if otherSequence == "" || otherSequence == ownSequence {
		t.Fatal("ordinary and own-device records collided on the same wire envelope")
	}
	fence.Lock()
	fixture.base.now = start.Add(2 * time.Millisecond)
	fence.Unlock()
	claim(sender, permission.RecipientDevice, attempt, permission.Revision, http.StatusOK)
	if replay := submit("submitOwnDeviceSync", permission.ProfileID, permission.RecipientDevice, body, 1, sender, http.StatusOK); replay != ownSequence {
		t.Fatal("soft drain did not keep the exact preexisting own-device reservation")
	}
	previousID := id
	id = strings.Repeat("6", 64)
	submit("submitOwnDeviceSync", permission.ProfileID, permission.RecipientDevice, body, 1, sender, http.StatusServiceUnavailable)
	id = previousID
	var list struct {
		Items []relayPendingEnvelope `json:"items"`
	}
	pending := map[string]any{"op": "pendingOwnDeviceSync", "senderDeviceId": permission.SenderDevice, "routeRevision": 1, "cursor": nil}
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, pending), http.StatusOK, &list)
	if len(list.Items) != 1 || list.Items[0].EnvelopeID != id || list.Items[0].ExpiresAtMS != expires {
		t.Fatalf("own discovery leaked storage identifiers or another lane: %+v", list.Items)
	}
	readRelayAttachmentHTTPTestResponse(t, directReceiver.post(t, ctx, map[string]any{"op": "pending", "cursor": nil}), http.StatusOK, &list)
	if len(list.Items) != 0 {
		t.Fatal("ordinary inbox enumerated own-device ciphertext")
	}
	address := map[string]any{"op": "fetchOwnDeviceSync", "senderId": permission.ProfileID,
		"senderDeviceId": permission.SenderDevice, "envelopeId": id, "routeRevision": 1}
	readRelayAttachmentHTTPTestResponse(t, directReceiver.post(t, ctx, address), http.StatusForbidden, nil)
	var delivered relayMailboxCiphertextReply
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, address), http.StatusOK, &delivered)
	if string(delivered.Ciphertext) != body || delivered.ExpiresAtMS != expires {
		t.Fatal("own fetch did not honor exact destination and stored bytes")
	}
	address["op"] = "acknowledgeOwnDeviceSync"
	digest := sha256.Sum256([]byte(body))
	address["digest"] = hex.EncodeToString(digest[:])
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, address), http.StatusOK, nil)
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, address), http.StatusOK, nil)
	address["op"] = "fetchOwnDeviceSync"
	delete(address, "digest")
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, address), http.StatusForbidden, nil)
	current := verifiedTestRelayRoster(t, fixture.proof)
	next := signTestRelayRoster(t, fixture.root, fixture.writer, current, fixture.base.now, fixture.replica)
	if _, err := gate.change(ctx, strings.Repeat("d", 64), func(ctx context.Context, tx *sql.Tx) error {
		_, err := observeRelayRoster(ctx, tx, fixture.base.scope, permission.ProfileID, fixture.base.now, 15*time.Minute, 4, next,
			func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
				return nil
			})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, pending), http.StatusForbidden, nil)
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, fromReplica), http.StatusForbidden, nil)
	begin(dial(ctx), permission.SenderDevice, permission.RosterHead, relayOwnDeviceSend, permission.ProfileID)
}

type ownDeviceDropResponse struct {
	http.ResponseWriter
	once    *atomic.Bool
	success bool
}

func (response *ownDeviceDropResponse) Unwrap() http.ResponseWriter { return response.ResponseWriter }
func (response *ownDeviceDropResponse) WriteHeader(code int) {
	response.success = code == http.StatusOK
	if !response.success || !response.once.CompareAndSwap(false, true) {
		response.success = false
		response.ResponseWriter.WriteHeader(code)
	}
}
func (response *ownDeviceDropResponse) Write(data []byte) (int, error) {
	if response.success {
		panic(http.ErrAbortHandler)
	}
	return response.ResponseWriter.Write(data)
}

func TestRelayOwnDeviceSyncNativeElectronHTTPS(t *testing.T) {
	testRelayOwnDeviceSyncNativeElectronHTTPS(t, false)
}

func TestRelayOwnSharedUnpinNativeElectronHTTPS(t *testing.T) {
	testRelayOwnDeviceSyncNativeElectronHTTPS(t, true)
}

func testRelayOwnDeviceSyncNativeElectronHTTPS(t *testing.T, sharedUnpin bool) {
	t.Helper()
	electron := os.Getenv("PAWTALK_TEST_SIGNAL_RELAY_ELECTRON")
	if runtime.GOOS != "windows" || electron == "" {
		t.Skip("requires the qualified Windows Electron and native encrypted storage fixture")
	}
	timeout := 75 * time.Second
	maximumSessions := 64
	if sharedUnpin {
		timeout = 150 * time.Second
		maximumSessions = 96
	}
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	// The combined scenario retains connection grants across both directions, storage reopens and reviewed archive pages.
	fixture := newOwnDeviceRelayFixture(t, ctx, maximumSessions, !sharedUnpin)
	fixture.base.gate.runtime.ownDeviceSync = true
	permission := fixture.permission
	reverse := permission
	reverse.SenderDevice, reverse.RecipientDevice = permission.RecipientDevice, permission.SenderDevice
	reverse.ExpiresMS = fixture.base.now.Add(90 * time.Second).UnixMilli()
	var sharedUnpinPair any
	if sharedUnpin {
		permission, reverse, sharedUnpinPair = seedNativeSharedUnpinPair(t, ctx, fixture)
	} else {
		if _, err := fixture.base.gate.change(ctx, strings.Repeat("f", 64), func(ctx context.Context, tx *sql.Tx) error {
			return storeRelayOwnDevicePermission(ctx, tx, fixture.base.scope, fixture.base.now, 0, reverse)
		}); err != nil {
			t.Fatal(err)
		}
	}
	// The separate Electron process uses real time. Once the fixture is
	// seeded, both server clocks must advance for each fresh TLS challenge.
	fixture.base.gate.clock = time.Now
	fixture.base.gate.runtime.clock = time.Now
	fixture.mailbox.signalPreKeys = &relaySignalPreKeyPolicy{maxTotal: 8, maxPerDevice: 4}
	handler := newRelayMailboxHTTPHandler(fixture.mailbox, 8)
	var submitLost, reverseSubmitLost, ackLost atomic.Bool
	var drainResponses, denyResponses atomic.Int32
	server, certificate := newRelayAttachmentHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 8192))
		if err != nil {
			http.Error(w, "fixture", http.StatusBadRequest)
			return
		}
		var body struct {
			Op                string `json:"op"`
			EnvelopeID        string `json:"envelopeId"`
			RecipientDeviceID string `json:"recipientDeviceId"`
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		if json.Unmarshal(raw, &body) == nil {
			switch body.Op {
			case "submitOwnDeviceSync":
				if body.EnvelopeID == strings.Repeat("9", 64) {
					denyResponses.Add(1)
					_ = writeRelayMailboxHTTP(w, http.StatusForbidden, map[string]string{"error": "denied"})
					return
				}
				if body.EnvelopeID == strings.Repeat("8", 64) {
					if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ptrel1.") {
						http.Error(w, "fixture", http.StatusBadRequest)
						return
					}
					drainResponses.Add(1)
					_ = writeRelayMailboxHTTP(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
					return
				}
				loss := &submitLost
				if body.RecipientDeviceID == permission.SenderDevice {
					loss = &reverseSubmitLost
				}
				w = &ownDeviceDropResponse{ResponseWriter: w, once: loss}
			case "acknowledgeOwnDeviceSync":
				w = &ownDeviceDropResponse{ResponseWriter: w, once: &ackLost}
			}
		}
		handler.ServeHTTP(w, r)
	}))
	fingerprint := sha256.Sum256(certificate.Certificate[0])
	input, err := json.Marshal(map[string]any{
		"dialOrigin": server.URL, "origin": "https://relay.pawtalk.net", "certPem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})),
		"relayId": fixture.base.scope.RelayID, "generationId": fixture.base.scope.GenerationID,
		"tlsFingerprint": hex.EncodeToString(fingerprint[:]), "profileId": permission.ProfileID, "rosterHead": permission.RosterHead,
		"routeRevision": permission.Revision, "expiresAtMs": permission.ExpiresMS, "roster": fixture.proof,
		"reverseRouteRevision": reverse.Revision, "reverseExpiresAtMs": reverse.ExpiresMS,
		"grantId": permission.GrantID, "ownDevicePreKey": true,
		"writerSeed": hex.EncodeToString(fixture.writer.Seed()), "replicaSeed": hex.EncodeToString(fixture.replica.Seed()),
		"sharedUnpinPair": sharedUnpinPair,
	})
	if err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs("../client/windows/tests/dm-own-device-sync-native.cjs")
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, electron, script, "--relay-https")
	command.Stdin = bytes.NewReader(input)
	output, err := command.CombinedOutput()
	if sharedUnpin {
		if err != nil || !bytes.Contains(output, []byte("PASS qualified permanent shared unpin and applied receipt over pinned Go HTTPS")) ||
			!submitLost.Load() || !reverseSubmitLost.Load() || !ackLost.Load() {
			t.Fatalf("native protected shared-unpin lane: %v, forward loss=%v, reverse loss=%v, ACK loss=%v\n%s",
				err, submitLost.Load(), reverseSubmitLost.Load(), ackLost.Load(), output)
		}
		t.Log(string(output))
		return
	}
	reviewedArchive := bytes.Contains(output, []byte("PASS complete multi-page exact reviewed text archive after both SQLCipher reopens"))
	if err != nil || !reviewedArchive || !submitLost.Load() || !reverseSubmitLost.Load() || !ackLost.Load() || drainResponses.Load() != 2 || denyResponses.Load() != 1 {
		t.Fatalf("native protected own-device lane: %v, reviewed archive=%v, submit response lost=%v, reverse submit response lost=%v, ACK response lost=%v, drain responses=%d, denied session probes=%d\n%s",
			err, reviewedArchive, submitLost.Load(), reverseSubmitLost.Load(), ackLost.Load(), drainResponses.Load(), denyResponses.Load(), output)
	}
	t.Log(string(output))
}

func seedNativeSharedUnpinPair(t *testing.T, ctx context.Context, fixture ownDeviceRelayTestFixture) (relayOwnDevicePermission, relayOwnDevicePermission, any) {
	t.Helper()
	base := fixture.base
	permission := fixture.permission
	permission.ExpiresMS = base.now.Add(3 * time.Minute).UnixMilli()
	devices := [2]string{permission.SenderDevice, permission.RecipientDevice}
	keys := [2]ed25519.PrivateKey{fixture.writer, fixture.replica}
	writerDirection := 0
	if devices[0] > devices[1] {
		devices[0], devices[1] = devices[1], devices[0]
		keys[0], keys[1] = keys[1], keys[0]
		writerDirection = 1
	}
	terms := relayPermanentOwnDeviceTerms{pair: relayPermanentOwnDevicePairKey{profile: permission.ProfileID, devices: devices},
		category: relayPermanentOwnDevicePairCategory, rosterHead: permission.RosterHead, grant: permission.GrantID,
		nonce: strings.Repeat("e", 64), expiresMS: permission.ExpiresMS, confirmUntilMS: base.now.Add(2 * time.Minute).UnixMilli()}
	digest, err := terms.digest(base.scope)
	if err != nil {
		t.Fatal(err)
	}
	var confirmations [2]string
	for i, device := range devices {
		frame, err := relayPermanentOwnDeviceConfirmationFrame(digest, device)
		if err != nil {
			t.Fatal(err)
		}
		confirmations[i] = b64.EncodeToString(ed25519.Sign(keys[i], frame))
	}
	previous, err := base.gate.authority.readStartupHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var approval relayPermanentOwnDeviceApproval
	head, err := base.gate.change(ctx, strings.Repeat("f", 64), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		approval, err = issueRelayPermanentOwnDevicePair(ctx, tx, base.scope, base.now, terms, confirmations, strings.Repeat("f", 64))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	// This native test joins the transactional issuer and both real transport
	// directions. The operator HTTP envelope is checked by its separate test.
	manifest := map[string]any{"previous": previous, "receipt": permanentOwnDevicePairReply(head, approval), "rootSeed": hex.EncodeToString(fixture.root.Seed()),
		"confirmations": confirmations, "issuedAtMs": base.now.UnixMilli(), "terms": map[string]any{
			"relayId": base.scope.RelayID, "generationId": base.scope.GenerationID, "profileId": permission.ProfileID,
			"deviceIds": devices, "category": terms.category, "rosterHead": terms.rosterHead, "grantId": terms.grant, "nonce": terms.nonce,
			"permissionRevisions": terms.revisions, "expiresAtMs": terms.expiresMS, "confirmUntilMs": terms.confirmUntilMS}}
	return approval.permission(terms.pair, writerDirection), approval.permission(terms.pair, 1-writerDirection), manifest
}
