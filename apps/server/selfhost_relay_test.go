//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func temporaryRelayFixtureBootstrap(t *testing.T) (temporaryRelayBootstrap, [32]byte) {
	t.Helper()
	bootstrap := temporaryRelayBootstrap{Binding: relayHostBinding{Project: "pawtalk-123456abcdef",
		RelayID: strings.Repeat("a", 64), Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)},
		Genesis: strings.Repeat("d", 64), Secret: strings.Repeat("e", 64)}
	secret, err := bootstrap.readSecret()
	if err != nil {
		t.Fatal(err)
	}
	return bootstrap, secret
}

// Model the parent's actual JSON exchange; every response is authenticated
// with the production request and response domains, its exact head and scope.
func temporaryRelayFixtureParent(t *testing.T, bootstrap temporaryRelayBootstrap, secret [32]byte) *temporaryRelayControl {
	t.Helper()
	binding := bootstrap.Binding
	head, err := planRelayGenesis(t.Context(), relaypolicy.FriendCodeScope{RelayID: binding.RelayID,
		GenerationID: binding.Generation}, bootstrap.Genesis)
	if err != nil {
		t.Fatal(err)
	}
	frames, server := io.Pipe()
	child, replies := io.Pipe()
	done := make(chan error, 1)
	t.Cleanup(func() {
		_ = server.Close()
		_ = replies.Close()
		if err := <-done; err != nil && err != io.EOF && err != io.ErrClosedPipe {
			t.Errorf("temporary Relay parent framing failed: %v", err)
		}
	})
	go func() {
		decoder, encoder := json.NewDecoder(frames), json.NewEncoder(replies)
		var prepared relayHostAuthorityHead
		genesis := false
		for {
			var frame struct {
				RelayHost struct {
					Kind    string
					Request json.RawMessage
				}
			}
			if err := decoder.Decode(&frame); err != nil {
				done <- err
				return
			}
			var received string
			var want, mac []byte
			switch kind := frame.RelayHost.Kind; kind {
			case "genesis", "observe":
				var request relayHostObservationRequest
				if json.Unmarshal(frame.RelayHost.Request, &request) != nil || request.relayHostBinding != binding ||
					request.Head != head || (kind == "genesis") == genesis || (kind == "observe" && prepared.valid()) {
					done <- errors.New("wrong temporary Relay observation head")
					return
				}
				domain := "observation"
				if kind == "genesis" {
					domain, genesis = "genesis", true
				}
				received = request.MAC
				want, _ = request.mac(secret, "pawtalk-relay-host-"+domain+"-request-v1")
				mac, _ = request.mac(secret, "pawtalk-relay-host-"+domain+"-response-v1")
			case "transition":
				var request relayHostTransitionRequest
				if json.Unmarshal(frame.RelayHost.Request, &request) != nil ||
					request.relayHostBinding != binding || request.Predecessor != head || !genesis {
					done <- errors.New("wrong temporary Relay transition binding")
					return
				}
				switch {
				case request.Action == relayHostPrepare && !prepared.valid():
					prepared = request.Successor
				case request.Action == relayHostFinalize && request.Successor == prepared:
					head, prepared = prepared, relayHostAuthorityHead{}
				default:
					done <- errors.New("wrong temporary Relay transition phase")
					return
				}
				received = request.MAC
				want, _ = request.mac(secret, relayHostTransitionRequestDomain)
				mac, _ = request.mac(secret, relayHostTransitionResponseDomain)
			default:
				done <- errors.New("unexpected temporary Relay request")
				return
			}
			actual, err := hex.DecodeString(received)
			if err != nil || !hmac.Equal(want, actual) {
				done <- errors.New("temporary Relay request authentication failed")
				return
			}
			if err := encoder.Encode(relayHostObservationResponse{MAC: hex.EncodeToString(mac)}); err != nil {
				done <- err
				return
			}
		}
	}()
	return newTemporaryRelayControl(io.MultiReader(strings.NewReader("\n"), child), json.NewEncoder(server))
}

func TestTemporarySelfhostRelayUsesExactProtectedEnrollment(t *testing.T) {
	ctx := t.Context()
	store := testMembershipStore(t)
	certificate, fingerprint, err := roomCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := newTestMemberSigner(71)
	owner := protectedSelfhostOwner{ProfileKey: hex.EncodeToString(keys.root.Public().(ed25519.PublicKey)),
		DeviceKey:    hex.EncodeToString(keys.device.Public().(ed25519.PublicKey)),
		AgreementKey: testRecipientKey(t, 12), Nickname: "Temporary owner", DeviceLabel: "Desktop"}
	pending, err := prepareProtectedSelfhost(ctx, store, fingerprint, owner)
	if err != nil {
		t.Fatal(err)
	}
	runtime, ready, err := pending.activate(ctx, store, signProtectedSelfhostFixture(t, pending.offer, fingerprint, owner.AgreementKey, keys))
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, secret := temporaryRelayFixtureBootstrap(t)
	control := temporaryRelayFixtureParent(t, bootstrap, secret)
	bad := ready
	bad.AnchorDigest = strings.Repeat("0", 64)
	if handler, release, err := prepareTemporarySelfhostRelay(ctx, ctx, runtime, bad, bootstrap, control); handler != nil || release != nil || err == nil {
		t.Fatal("foreign activation accepted")
	}
	if runtime.store.temporaryRelayActivation != nil {
		t.Fatal("foreign activation populated the writer")
	}
	startupCtx, finishStartup := context.WithCancel(ctx)
	relay, release, err := prepareTemporarySelfhostRelay(ctx, startupCtx, runtime, ready, bootstrap, control)
	finishStartup()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	broker := relay.mailbox.broker.(*embeddedRelayBroker)
	if broker.mailboxStorageClass != "volatile" || broker.backupStore != "" || !standaloneRelaySharesWriter(runtime.store, relay) {
		t.Fatal("temporary Relay is not a memory queue on the exact protected writer")
	}
	if broker.server.Addr() != nil {
		t.Fatal("temporary Relay exposed a broker listener")
	}
	server := httptest.NewUnstartedServer(restrictTemporarySelfhostRelay(protectedStandaloneHTTPHandler(runtime, config{}, nil, relay)))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}}
	server.StartTLS()
	defer server.Close()
	client := selfhostPinnedClient(certificate.Leaf, fingerprint)
	defer client.CloseIdleConnections()
	request := func(method, path, token string, input any, status int, output any) {
		t.Helper()
		selfhostFixtureRequest(t, client, server.URL, method, path, token, input, status, output)
	}
	response, err := client.Get(server.URL + relayCapabilityPath)
	if err != nil {
		t.Fatal(err)
	}
	var capability relayCapabilityReply
	err = json.NewDecoder(response.Body).Decode(&capability)
	_ = response.Body.Close()
	if err != nil || response.StatusCode != 200 || capability.RelayID != bootstrap.Binding.RelayID ||
		capability.GenerationID != bootstrap.Binding.Generation ||
		!slices.Equal(capability.Features, []string{"mailbox", "direct-consent-issue", "consent-signal-identity", "consent-prekey", "consent-receipt"}) ||
		!slices.Equal(response.Header.Values(relayCandidateConsentHeader), []string{"1"}) ||
		!slices.Equal(response.Header.Values("PawTalk-Temporary-Room-Enrollment"), []string{"1"}) ||
		response.Header.Get(relayMailboxStorageHeader) != "" {
		t.Fatalf("unexpected temporary Relay discovery: status=%d capability=%+v err=%v", response.StatusCode, capability, err)
	}
	request(http.MethodGet, relayEnrollmentPolicyPath, "", nil, http.StatusUnauthorized, nil)
	request(http.MethodPost, relayInvitationMakePath, "", struct{}{}, http.StatusNotFound, nil)

	var challenge protectedSessionChallenge
	request(http.MethodGet, "/api/v3/session/challenge", "", nil, http.StatusOK, &challenge)
	frame, err := signatureFrame("pawtalk-protected-session-v1", ready.ServerID, ready.CutoverDigest, ready.Binding, challenge.Nonce, ready.OwnerDeviceID)
	if err != nil {
		t.Fatal(err)
	}
	var session protectedSessionReceipt
	request(http.MethodPost, "/api/v3/session/open", "", protectedSessionRequest{DeviceID: ready.OwnerDeviceID,
		Nonce: challenge.Nonce, Signature: b64.EncodeToString(ed25519.Sign(keys.device, frame))}, http.StatusCreated, &session)
	var policy relayEnrollmentPolicyReply
	request(http.MethodGet, relayEnrollmentPolicyPath, session.Token, nil, http.StatusOK, &policy)
	if policy.RelayID != capability.RelayID || policy.GenerationID != capability.GenerationID {
		t.Fatal("temporary member enrollment changed the verified generation")
	}

	friends := newTestMemberSigner(72)
	sibling := newTestMemberSigner(73).device
	siblingID := publicKeyID(sibling.Public().(ed25519.PublicKey))
	proof := signTestRelayRoster(t, friends.root, friends.device, verifiedRelayRoster{}, time.Now(), sibling)
	verified := verifiedTestRelayRoster(t, proof)
	target := relayEnrollmentIntent{RelayAudience: capability.RelayID, RelayGeneration: capability.GenerationID,
		FriendsProfileID: verified.profileID, FriendsDeviceID: proof.Approval.WriterDevice, FriendsRosterHead: verified.head}
	targetFields := func(intent relayEnrollmentIntent) map[string]string {
		return map[string]string{"relayAudience": intent.RelayAudience, "relayGeneration": intent.RelayGeneration,
			"friendsProfileId": intent.FriendsProfileID, "friendsDeviceId": intent.FriendsDeviceID,
			"friendsRosterHead": intent.FriendsRosterHead}
	}
	stale := target
	stale.RelayGeneration = strings.Repeat("f", 64)
	request(http.MethodPost, relayEnrollmentPreparePath, session.Token, targetFields(stale), http.StatusForbidden, nil)
	var grantCount int
	if err := store.db.QueryRow("SELECT count(*) FROM relay_admission_grants").Scan(&grantCount); err != nil || grantCount != 0 {
		t.Fatal("Community membership or invalid generation granted Relay access")
	}
	var issued struct{ Intent relayEnrollmentIntent }
	request(http.MethodPost, relayEnrollmentPreparePath, session.Token, targetFields(target), http.StatusOK, &issued)
	frame, err = issued.Intent.frame()
	if err != nil || issued.Intent.CutoverDigest != ready.CutoverDigest {
		t.Fatal("temporary enrollment did not bind the exact signed activation")
	}
	input := map[string]any{"intent": issued.Intent, "roster": proof,
		"communitySignature": b64.EncodeToString(ed25519.Sign(keys.device, frame)),
		"friendsSignature":   b64.EncodeToString(ed25519.Sign(friends.device, frame))}
	var result relayProtectedEnrollmentGrant
	request(http.MethodPost, relayEnrollmentCommitPath, session.Token, input, http.StatusOK, &result)
	if result.GrantID == "" || result.Reused {
		t.Fatalf("no first-time exact temporary member grant: %+v", result)
	}
	request(http.MethodPost, relayEnrollmentCommitPath, session.Token, input, http.StatusOK, &result)
	if !result.Reused {
		t.Fatal("same signed intent did not recover its existing grant")
	}
	scope := relay.mailbox.gate.authority.scope
	gate := relay.mailbox.gate
	actor := relayDirectRoutePairParticipant{Device: relayDirectRoutePairDevice{ProfileID: target.FriendsProfileID,
		DeviceID: target.FriendsDeviceID}, GrantID: result.GrantID, RosterHead: target.FriendsRosterHead}
	siblingActor := actor
	siblingActor.Device.DeviceID = siblingID
	readWitness := func(actor relayDirectRoutePairParticipant) (relayTemporaryEnrollment, error) {
		var witness relayTemporaryEnrollment
		err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
			var err error
			witness, err = gate.runtime.store.requireRelayTemporaryEnrollment(ctx, tx, scope, actor, time.Now())
			return err
		})
		return witness, err
	}
	if _, err := readWitness(actor); !errors.Is(err, errRelayEnrollmentDenied) {
		t.Fatalf("unpublished roster authorized device witness: %v", err)
	}
	publish := func(operation string, proof relayRosterProof) {
		t.Helper()
		if _, err := gate.change(ctx, strings.Repeat(operation, 64), func(ctx context.Context, tx *sql.Tx) error {
			decision, err := observeRelayRoster(ctx, tx, scope, target.FriendsProfileID, time.Now(), 10*time.Minute, 16, proof,
				func(ctx context.Context, query membershipIdentityQuery, _ relaypolicy.FriendCodeScope, profile string, at time.Time) error {
					_, err := relaypolicy.ActiveGrantExpiry(ctx, query, at.UnixMilli(), profile, actor.GrantID)
					return err
				})
			if err == nil && decision != relayRosterAccepted {
				t.Fatalf("publish fixture roster got %s", decision)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	publish("1", proof)
	witness, err := readWitness(actor)
	if err != nil || witness.Revision != 1 || witness.CommunityDeviceID != session.DeviceID || witness.ExpiresMS != proof.Record.ExpiresMS {
		t.Fatalf("exact enrolled device witness unavailable: %+v, %v", witness, err)
	}
	if _, err := readWitness(siblingActor); !errors.Is(err, errRelayEnrollmentDenied) {
		t.Fatalf("signed roster or profile grant authorized independently unenrolled sibling: %v", err)
	}
	siblingTarget := target
	siblingTarget.FriendsDeviceID = siblingID
	request(http.MethodGet, "/api/v3/session/challenge", "", nil, http.StatusOK, &challenge)
	frame, err = signatureFrame("pawtalk-protected-session-v1", ready.ServerID, ready.CutoverDigest, ready.Binding, challenge.Nonce, ready.OwnerDeviceID)
	if err != nil {
		t.Fatal(err)
	}
	var secondSession protectedSessionReceipt
	request(http.MethodPost, "/api/v3/session/open", "", protectedSessionRequest{DeviceID: ready.OwnerDeviceID,
		Nonce: challenge.Nonce, Signature: b64.EncodeToString(ed25519.Sign(keys.device, frame))}, http.StatusCreated, &secondSession)
	request(http.MethodPost, relayEnrollmentPreparePath, secondSession.Token, targetFields(siblingTarget), http.StatusOK, &issued)
	frame, err = issued.Intent.frame()
	if err != nil {
		t.Fatal(err)
	}
	input = map[string]any{"intent": issued.Intent, "roster": proof,
		"communitySignature": b64.EncodeToString(ed25519.Sign(keys.device, frame)),
		"friendsSignature":   b64.EncodeToString(ed25519.Sign(friends.device, frame))}
	request(http.MethodPost, relayEnrollmentCommitPath, secondSession.Token, input, http.StatusForbidden, nil)
	input["friendsSignature"] = b64.EncodeToString(ed25519.Sign(sibling, frame))
	request(http.MethodPost, relayEnrollmentCommitPath, secondSession.Token, input, http.StatusOK, &result)
	if result.GrantID != actor.GrantID || !result.Reused {
		t.Fatalf("sibling witness changed the current profile grant: %+v", result)
	}
	if siblingWitness, err := readWitness(siblingActor); err != nil || siblingWitness.DeviceID != siblingID || siblingWitness.Revision != 1 {
		t.Fatalf("separately signed sibling enrollment missing: %+v, %v", siblingWitness, err)
	}
	if err := store.db.QueryRow("SELECT count(*) FROM relay_admission_grants").Scan(&grantCount); err != nil || grantCount != 1 {
		t.Fatalf("device witnesses issued additional profile grants: %d, %v", grantCount, err)
	}
	successor := signTestRelayRoster(t, friends.root, friends.device, verified, time.Now(), sibling)
	publish("2", successor)
	siblingActor.RosterHead = verifiedTestRelayRoster(t, successor).head
	if _, err := readWitness(actor); !errors.Is(err, errRelayEnrollmentDenied) {
		t.Fatalf("old-head actor retained a witness after roster selection changed: %v", err)
	}
	if _, err := readWitness(siblingActor); !errors.Is(err, errRelayEnrollmentDenied) {
		t.Fatalf("new-head actor inherited witness without new enrollment: %v", err)
	}
}

func TestTemporaryRelayBootstrapAndReplyStrictness(t *testing.T) {
	bootstrap, _ := temporaryRelayFixtureBootstrap(t)
	input, err := json.Marshal(bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	if actual, ok := readTemporaryRelayBootstrap(input); !ok || actual != bootstrap {
		t.Fatal("temporary Relay startup envelope did not round-trip")
	}
	for _, raw := range []string{
		`{}`, strings.Replace(string(input), `"secret":`, `"genesis":"duplicate","secret":`, 1),
		strings.Replace(string(input), `"project":`, `"runtimeId":"duplicate","project":`, 1),
	} {
		if _, ok := readTemporaryRelayBootstrap([]byte(raw)); ok {
			t.Fatal("non-exact temporary Relay startup envelope accepted")
		}
	}
	child, parent := io.Pipe()
	defer parent.Close()
	var out bytes.Buffer
	control := newTemporaryRelayControl(child, json.NewEncoder(&out))
	if _, err := parent.Write([]byte("{\"mac\":\"unsolicited\"}\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-control.broken:
	case <-time.After(time.Second):
		t.Fatal("unsolicited malformed reply did not close the Relay control")
	}
	select {
	case <-control.parentDone:
		t.Fatal("bad Relay reply ended the independent Community parent lifetime")
	default:
	}
	if _, err := control.exchange(context.Background(), "observe", struct{}{}, time.Now().Add(time.Second).UnixMilli()); err == nil {
		t.Fatal("broken Relay control remained eligible for requests")
	}
}

func TestTemporaryRelayHostExchangeHonorsShorterStartupDeadline(t *testing.T) {
	reader, writer := io.Pipe()
	defer writer.Close()
	control := newTemporaryRelayControl(reader, json.NewEncoder(io.Discard))
	startup, finish := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer finish()
	result := make(chan error, 1)
	go func() {
		_, err := control.exchange(startup, "genesis", struct{}{}, time.Now().Add(5*time.Second).UnixMilli())
		result <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, errRelayHostObservationDenied) && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("optional Relay survived its startup deadline: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("optional Relay waited for the later Host deadline")
	}
}

func TestTemporaryRelayLimitsIngressToLAN(t *testing.T) {
	handler := restrictTemporarySelfhostRelay(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	for _, test := range []struct {
		remote string
		path   string
		status int
	}{
		{"127.0.0.1:7777", relayCapabilityPath, http.StatusAccepted},
		{"10.20.30.40:7777", relayEnrollmentCommitPath, http.StatusAccepted},
		{"192.0.2.1:7777", relayMailboxHTTPPath, http.StatusNotFound},
		{"192.0.2.1:7777", relayTypingHTTPPath, http.StatusNotFound},
		{"[fc00::1]:7777", relayCapabilityPath, http.StatusNotFound},
		{"192.0.2.1:7777", "/api/config", http.StatusAccepted},
	} {
		req := httptest.NewRequest(http.MethodGet, test.path, nil)
		req.RemoteAddr = test.remote
		req.Header.Set("X-Forwarded-For", "127.0.0.1")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != test.status {
			t.Errorf("temporary Relay ingress %s %s gave %d, want %d", test.remote, test.path, response.Code, test.status)
		}
	}
}
