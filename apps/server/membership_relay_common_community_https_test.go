//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"pawtalk/server/internal/access"
	"pawtalk/server/internal/relaypolicy"
)

func TestCommonCommunityTwoMemberHTTPSHostPositive(t *testing.T) {
	testCommonCommunityTwoMemberHTTPSHost(t, "")
}

func TestCommonCommunityTwoElectronHTTPSHost(t *testing.T) {
	testCommonCommunityTwoMemberHTTPSHost(t, nativeRelayElectron(t))
}

func TestCommonCommunityIndependentElectronHTTPSHost(t *testing.T) {
	t.Setenv("PAWTALK_QUALIFY_V38_INDEPENDENT_PROCESSES", "1")
	testCommonCommunityTwoMemberHTTPSHost(t, nativeRelayElectron(t))
}

func seedV38IndependentDirectConsent(t *testing.T, ctx context.Context, publisher relayDirectConsentPublisher,
	sender, reader relayDirectRoutePairParticipant) relayFanoutConsent {
	t.Helper()
	now := publisher.gate.clock().Truncate(time.Millisecond)
	first, second := sender, reader
	if first.Device.ProfileID > second.Device.ProfileID {
		first, second = second, first
	}
	terms := relayDirectConsentTerms{route: relayVerifiedDirectRoutePairConsent{
		Scope: publisher.gate.authority.scope, First: first, Second: second,
		ExpectedRevisions: [2]int64{1, 1},
		ExpiresAtMS:       now.Add(90 * time.Second).UnixMilli(), PolicyExpiresAtMS: now.Add(90 * time.Second).UnixMilli(),
	}, challenge: strings.Repeat("1", 64), challengeExpires: now.Add(10 * time.Second).UnixMilli()}
	digest, err := terms.digest(publisher.limits.policy)
	if err != nil {
		t.Fatal(err)
	}
	key := relaypolicy.FriendRequestInboxKey{RequesterID: sender.Device.ProfileID, RequestID: strings.Repeat("3", 64)}
	if _, err := publisher.gate.change(ctx, strings.Repeat("5", 64), func(ctx context.Context, tx *sql.Tx) error {
		ok, err := storeRelayDirectConsentOffer(ctx, tx, key, terms, digest, 2, now)
		if err == nil && !ok {
			return errors.New("V38 direct consent offer was not stored")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for index, participant := range []relayDirectRoutePairParticipant{sender, reader} {
		committed, err := publisher.confirm(ctx, terms, participant.Device,
			func(context.Context, *sql.Tx) (relayDirectRoutePairParticipant, error) { return participant, nil })
		if err != nil || committed != (index == 1) {
			t.Fatalf("V38 direct consent half %d: committed=%t, %v", index+1, committed, err)
		}
	}
	return relayFanoutConsent{reader.Device.DeviceID, key.RequestID, digest}
}

func testCommonCommunityTwoMemberHTTPSHost(t *testing.T, electron string) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx := t.Context()
	store := fixture.runtime.store
	// Production installs this table under guarded Host genesis. The projection
	// fixture needs that schema before measuring authority-bearing changes.
	schemaTx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureCommunityDisclosureHeadSchema(ctx, schemaTx); err != nil {
		_ = schemaTx.Rollback()
		t.Fatal(err)
	}
	if err := schemaTx.Commit(); err != nil {
		t.Fatal(err)
	}
	owner := fixture.member
	guestKey := newTestMemberSigner(72)
	capability := newTestMemberSigner(73).device
	policy, err := access.ReadPolicyHead(ctx, store.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	projection := func() string {
		t.Helper()
		tx, err := store.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		digest, err := communityDisclosureAuthorityDigest(ctx, tx)
		if err != nil {
			t.Fatal(err)
		}
		return digest
	}
	beforeAdmission := projection()
	invite := access.InviteCreate{ID: strings.Repeat("a", 32), TokenHash: publicKeyID(capability.Public().(ed25519.PublicKey)), PolicyDigest: policy.Digest}
	actor := access.Principal{ProfileID: owner.ProfileID, DeviceID: owner.DeviceID}
	inviteFrame, err := protectedInvitationFrame(fixture.runtime.serverID, actor, invite, 1)
	if err != nil {
		t.Fatal(err)
	}
	invite.Signature = ed25519.Sign(fixture.communityKey.device, inviteFrame)
	community := access.NewStoreWithClock(store.db, store.now)
	if _, err := community.CreateInvite(ctx, store.protectedSession(owner.Token), verifyProtectedInvitation, invite); err != nil {
		t.Fatal(err)
	}
	afterInvite := projection()
	if afterInvite == beforeAdmission {
		t.Fatal("full Community disclosure projection missed an invite change")
	}
	claim := access.InviteRedeem{InviteID: invite.ID, OperationID: strings.Repeat("b", 32), Nickname: "Guest",
		InvitePublicKey:  b64.EncodeToString(capability.Public().(ed25519.PublicKey)),
		ProfilePublicKey: b64.EncodeToString(guestKey.root.Public().(ed25519.PublicKey)),
		DevicePublicKey:  b64.EncodeToString(guestKey.device.Public().(ed25519.PublicKey)),
		AgreementKey:     testRecipientKey(t, 72)}
	claimFrame, err := protectedInviteRedemptionFrame(fixture.runtime.serverID, fixture.runtime.cutoverDigest, claim)
	if err != nil {
		t.Fatal(err)
	}
	claim.InviteSignature = b64.EncodeToString(ed25519.Sign(capability, claimFrame))
	claim.ProfileSignature = b64.EncodeToString(ed25519.Sign(guestKey.root, claimFrame))
	claim.DeviceSignature = b64.EncodeToString(ed25519.Sign(guestKey.device, claimFrame))
	guest, err := community.RedeemInvite(ctx, claim, fixture.runtime.verifyInviteApplicant,
		verifyProtectedInvitationSignature, verifyProtectedPolicyDraft, nil)
	if err != nil {
		t.Fatal(err)
	}
	current, err := access.ReadPolicyHead(ctx, store.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	// An admitted guest can become eligible for disclosure without a new
	// protected policy head. A Host floor over that head alone cannot prove
	// freshness of Community membership after a database restore.
	if current.Draft.Revision != policy.Draft.Revision || current.Digest != policy.Digest {
		t.Fatal("invite admission unexpectedly changed the protected policy head")
	}
	if afterAdmission := projection(); afterAdmission == afterInvite {
		t.Fatal("full Community disclosure projection missed an admission under an unchanged policy head")
	}
	friends := [2]testMemberSigner{newTestMemberSigner(74), newTestMemberSigner(75)}
	communityKeys := [2]ed25519.PrivateKey{fixture.communityKey.device, guestKey.device}
	profiles := [2]string{owner.ProfileID, guest.ProfileID}
	devices := [2]string{owner.DeviceID, guest.DeviceID}
	var request relayCommonCommunityRequest
	request.ServerID, request.CutoverDigest = fixture.runtime.serverID, fixture.runtime.cutoverDigest
	request.RelayID, request.GenerationID = fixture.scope.RelayID, fixture.scope.GenerationID
	request.PolicyRevision, request.PolicyDigest = current.Draft.Revision, current.Digest
	request.Nonce, request.ExpiresAtMS = strings.Repeat("c", 64), fixture.clock.Add(time.Minute).UnixMilli()
	parties := [2]*relayCommunityDisclosureParty{&request.First, &request.Second}
	// Seed the two authenticated Community members, grants and routes before
	// arming either Host ledger. Subsequent consent writes use both guards.
	seedNow := fixture.clock
	rosterProofs := [2]relayRosterProof{
		signTestRelayRoster(t, friends[0].root, friends[0].device, verifiedRelayRoster{}, seedNow),
		signTestRelayRoster(t, friends[1].root, friends[1].device, verifiedRelayRoster{}, seedNow),
	}
	_, err = fixture.gate.change(ctx, strings.Repeat("d", 64), func(ctx context.Context, tx *sql.Tx) error {
		for i, party := range parties {
			proof := rosterProofs[i]
			verified := verifiedTestRelayRoster(t, proof)
			decision, err := observeRelayRoster(ctx, tx, fixture.scope, verified.profileID, seedNow,
				15*time.Minute, 4, proof, func(context.Context, membershipIdentityQuery,
					relaypolicy.FriendCodeScope, string, time.Time) error {
					return nil
				})
			if err != nil || decision != relayRosterAccepted {
				return fmt.Errorf("roster %d: %s: %w", i, decision, err)
			}
			*party = relayCommunityDisclosureParty{FriendsProfileID: verified.profileID,
				FriendsDeviceID: proof.Approval.WriterDevice, FriendsRosterHead: verified.head,
				GrantID:            "common-community-" + string(rune('a'+i)),
				CommunityProfileID: profiles[i], CommunityDeviceID: devices[i]}
			if err := relaypolicy.IssueCommunityGrant(ctx, tx, seedNow,
				testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4, ReservedMembers: 2}), 3,
				party.CommunityProfileID, relaypolicy.GrantRequest{ID: party.GrantID,
					ProfileID: party.FriendsProfileID, Source: relaypolicy.MembershipGrant,
					MembershipIncarnation: party.GrantID, ExpiresAt: seedNow.Add(time.Hour)}); err != nil {
				return fmt.Errorf("community grant %d: %w", i, err)
			}
		}
		for _, pair := range [2][2]relayCommunityDisclosureParty{{request.First, request.Second},
			{request.Second, request.First}} {
			route := relayDirectRoutePermission{SenderID: pair[0].FriendsProfileID,
				SenderDeviceID: pair[0].FriendsDeviceID, SenderGrantID: pair[0].GrantID,
				RecipientID: pair[1].FriendsProfileID, RecipientDeviceID: pair[1].FriendsDeviceID,
				RecipientGrantID: pair[1].GrantID, Revision: 1,
				ExpiresAtMS: seedNow.Add(time.Hour).UnixMilli()}
			if err := storeRelayDirectRoute(ctx, tx, fixture.scope, seedNow, 0, route); err != nil {
				return fmt.Errorf("direct route: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if request.First.FriendsProfileID > request.Second.FriendsProfileID {
		request.First, request.Second = request.Second, request.First
		communityKeys[0], communityKeys[1] = communityKeys[1], communityKeys[0]
	}
	frame, err := request.frame()
	if err != nil {
		t.Fatal(err)
	}
	request.First.Signature = b64.EncodeToString(ed25519.Sign(communityKeys[0], frame))
	request.Second.Signature = b64.EncodeToString(ed25519.Sign(communityKeys[1], frame))
	stored := relayCommonCommunityStoredRequest{Version: 3, Request: request,
		FirstRevision: 1, SecondRevision: 1}
	stored.Request.First.Signature, stored.Request.Second.Signature = "", ""

	hostScope := relayCommunityAuthorityScope{Project: fixture.gate.project, ServerID: request.ServerID,
		CutoverDigest: request.CutoverDigest, RelayID: request.RelayID, GenerationID: request.GenerationID}
	// The independent test Host starts from the committed full projection.
	// Its head lives outside SQLite and is never read back from Server data
	// when an HTTP proof is requested.
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var serial int64
	if err := tx.QueryRowContext(ctx, `SELECT serial FROM community_disclosure_mutation_marker WHERE id=1`).Scan(&serial); err != nil {
		t.Fatal(err)
	}
	hostHead := relayCommunityAuthorityHead{Sequence: 1, OperationID: strings.Repeat("2", 64)}
	hostHead.AuthorityDigest, err = communityDisclosureAuthorityDigest(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	initialHostHead := hostHead
	if _, err := tx.ExecContext(ctx, `INSERT INTO community_disclosure_authority
		(id,project,server_id,cutover_digest,relay_id,generation_id,sequence,operation_id,authority_digest,mutation_serial)
		VALUES(1,?,?,?,?,?,?,?,?,?)`, hostScope.Project, hostScope.ServerID, hostScope.CutoverDigest,
		hostScope.RelayID, hostScope.GenerationID, hostHead.Sequence, hostHead.OperationID,
		hostHead.AuthorityDigest, serial); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	issuer := ed25519.NewKeyFromSeed(bytesOf(23, ed25519.SeedSize))
	issuerPublic := issuer.Public().(ed25519.PublicKey)
	var hostSecret [32]byte
	hostSecret[0] = 9
	var pending *relayCommunityAuthorityHead
	var hostOperations []string
	hostClient := communityDisclosureHostRuntimeClient{scope: hostScope,
		runtimeID: strings.Repeat("a", 32), secret: hostSecret,
		clock: func() time.Time { return fixture.clock }}
	hostClient.exchange = func(_ context.Context, raw []byte) ([]byte, error) {
		var envelope struct {
			Operation string                    `json:"operation"`
			Request   relayCommunityHostRequest `json:"request"`
		}
		if err := json.Unmarshal(raw, &envelope); err != nil {
			return nil, err
		}
		r := envelope.Request
		if envelope.Operation != "community-disclosure" || r.Scope != hostScope {
			return nil, errors.New("foreign Host request")
		}
		hostOperations = append(hostOperations, r.Action)
		switch r.Action {
		case "beginRuntime":
			if r.Head == nil || *r.Head != hostHead {
				return nil, errors.New("Host begin on stale head")
			}
		case "prepare":
			if r.Predecessor == nil || *r.Predecessor != hostHead || r.NextSequence == nil ||
				*r.NextSequence != hostHead.Sequence+1 || pending != nil {
				return nil, errors.New("Host prepare mismatch")
			}
			pending = &relayCommunityAuthorityHead{Sequence: *r.NextSequence, OperationID: r.OperationID}
		case "finalize":
			if r.Predecessor == nil || *r.Predecessor != hostHead || r.Successor == nil || pending == nil ||
				r.Successor.Sequence != pending.Sequence || r.Successor.OperationID != pending.OperationID {
				return nil, errors.New("Host finalize mismatch")
			}
			hostHead, pending = *r.Successor, nil
		case "observe":
			if r.Head == nil || *r.Head != hostHead {
				return nil, errors.New("Host refused stale observation")
			}
			artifact := relayCommunityClientAttestation{Schema: 1, Scope: hostScope, Head: hostHead,
				RequestDigest: r.RequestDigest, ProofNonce: r.ProofNonce, ExpiresAtMS: r.ExpiresAtMS,
				IssuerKeyID: publicKeyID(issuerPublic)}
			artifactFrame, err := artifact.frame()
			if err != nil {
				return nil, err
			}
			artifact.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(issuer, artifactFrame))
			mac, err := r.observeResponseMAC(hostSecret, artifact)
			if err != nil {
				return nil, err
			}
			return json.Marshal(relayCommunityHostResponse{Schema: 3, Action: r.Action,
				Nonce: r.Nonce, Attestation: &artifact, MAC: hex.EncodeToString(mac)})
		case "endRuntime":
			if r.Committed == nil || *r.Committed != hostHead {
				return nil, errors.New("Host end on stale head")
			}
		default:
			return nil, errors.New("unexpected Host operation")
		}
		mac, err := r.mac(hostSecret, true)
		if err != nil {
			return nil, err
		}
		return json.Marshal(relayCommunityHostResponse{Schema: 2, Action: r.Action, Nonce: r.Nonce, MAC: hex.EncodeToString(mac)})
	}
	closeGuard, err := openCommunityDisclosureGuard(ctx, store.db, hostScope, hostClient)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := closeGuard(t.Context()); err != nil {
			t.Errorf("Host runtime close: %v", err)
		}
	}()
	if electron == "" {
		fixture.gate.runtime.authorizeSelected = relayLedgerSessionAuthority(relayDirectReceive)
	} else {
		fixture.gate.runtime.authorizeSelected = relayLedgerSessionAuthority(relayDirectSend | relayDirectReceive)
	}
	fixture.gate.runtime.limits.MaxActive = 4
	mailbox := relayDeviceMailbox{gate: fixture.gate, authorize: authorizeStoredRelayDirectRoute}
	if electron != "" {
		streamID, err := relaypolicy.DeviceMailboxBrokerStreamID(fixture.scope)
		if err != nil {
			t.Fatal(err)
		}
		budget := relaypolicy.DeviceMailboxBrokerBudget{StreamID: streamID, MaxRecords: 32,
			MaxBytes: 512 << 10, PayloadOverheadBytes: relayBrokerMinPayloadCharge,
			MarkerBytes: relayBrokerMinMarkerCharge}
		broker, err := openEmbeddedRelayBrokerStream(ctx, t.TempDir(), fixture.scope,
			budget, 8192, nil, jetstream.FileStorage, true)
		if err != nil {
			t.Fatal(err)
		}
		defer broker.Close()
		mailbox.broker = broker
		mailbox.maxTTL = time.Minute
		mailbox.limits = relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 8192,
			MaxReservedBytes: 65536, MaxReservations: 16}
		if os.Getenv("PAWTALK_QUALIFY_V38_INDEPENDENT_PROCESSES") == "1" {
			mailbox.directConsent = &relayDirectConsentHTTPPolicy{maxOffers: 1, limits: relayDirectConsentLimits{
				maxPairs: 1, challengeTTL: 15 * time.Second, maxLease: 2 * time.Minute,
				policy: strings.Repeat("a", 64),
			}}
		}
	}
	handler := newRelayMailboxHTTPHandler(mailbox, 2).(*relayMailboxHTTPHandler)
	if err := attachCommonCommunityHostIssuer(handler, hostClient,
		base64.RawURLEncoding.EncodeToString(issuerPublic), true); err != nil {
		t.Fatal(err)
	}
	var directConsent *relayFanoutConsent
	if mailbox.directConsent != nil {
		toParticipant := func(p relayCommunityDisclosureParty) relayDirectRoutePairParticipant {
			return relayDirectRoutePairParticipant{Device: relayDirectRoutePairDevice{
				ProfileID: p.FriendsProfileID, DeviceID: p.FriendsDeviceID,
			}, GrantID: p.GrantID, RosterHead: p.FriendsRosterHead}
		}
		publisher := relayDirectConsentPublisher{gate: fixture.gate, limits: mailbox.directConsent.limits}
		seeded := seedV38IndependentDirectConsent(t, ctx, publisher,
			toParticipant(request.First), toParticipant(request.Second))
		directConsent = &seeded
	}
	var restoreHostHead *relayCommunityAuthorityHead
	served := http.Handler(handler)
	if electron != "" {
		// Test-only control acts on the independent Host record; it never edits
		// the Server SQLite ledger. The application route stays unchanged.
		served = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/qa/v38/host-rollback" && restoreHostHead == nil {
				before := hostHead
				restoreHostHead = &before
				hostHead = initialHostHead
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if r.Method == http.MethodPost && r.URL.Path == "/qa/v38/host-restore" && restoreHostHead != nil {
				hostHead, restoreHostHead = *restoreHostHead, nil
				w.WriteHeader(http.StatusNoContent)
				return
			}
			handler.ServeHTTP(w, r)
		})
	}

	// A real TLS 1.3 connection, with an exact certificate pin, is used for
	// both device session authentication and the Community operations.
	certificate, _, err := roomCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(served)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}}
	server.StartTLS()
	defer server.Close()
	pinned := sha256.Sum256(certificate.Certificate[0])
	if electron != "" {
		runCommonCommunityTwoElectronHTTPSHost(t, ctx, electron, server.URL,
			certificate.Certificate[0], hostScope, issuerPublic, current.Draft.Revision,
			current.Digest, fixture.clock.UnixMilli(), request, friends, communityKeys, rosterProofs, directConsent)
		expectedSequence := int64(4)
		if directConsent != nil {
			expectedSequence++
		}
		if hostHead.Sequence != expectedSequence {
			t.Fatalf("Electron revoke did not finalize Host sequence %d: %+v", expectedSequence, hostHead)
		}
		return
	}
	clients := [2]*v38HostHTTPDevice{}
	for i, party := range [2]relayCommunityDisclosureParty{request.First, request.Second} {
		var signer ed25519.PrivateKey
		for _, friend := range friends {
			if publicKeyID(friend.device.Public().(ed25519.PublicKey)) == party.FriendsDeviceID {
				signer = friend.device
			}
		}
		if signer == nil {
			t.Fatal("missing Friends signer")
		}
		clients[i] = newV38HostHTTPDevice(t, server.URL, pinned, fixture.scope,
			party, signer)
		defer clients[i].close()
		clients[i].authenticate(ctx)
	}
	for i, party := range [2]relayCommunityDisclosureParty{request.First, request.Second} {
		peer := request.Second
		if i == 1 {
			peer = request.First
		}
		action := relaySharedCommunityConsentAction{Version: 1, ServerID: request.ServerID,
			CutoverDigest: request.CutoverDigest, RelayID: request.RelayID,
			GenerationID: request.GenerationID, OwnerFriendsProfileID: party.FriendsProfileID,
			PeerFriendsProfileID: peer.FriendsProfileID, FriendsDeviceID: party.FriendsDeviceID,
			FriendsRosterHead: party.FriendsRosterHead, CommunityProfileID: party.CommunityProfileID,
			CommunityDeviceID: party.CommunityDeviceID, GrantID: party.GrantID,
			Purpose: relaySharedCommunityPurpose, State: "active", Revision: 1,
			IssuedAtMS: fixture.clock.UnixMilli(), ExpiresAtMS: fixture.clock.Add(time.Minute).UnixMilli()}
		frame, err := action.frame()
		if err != nil {
			t.Fatal(err)
		}
		var friendSigner ed25519.PrivateKey
		for _, friend := range friends {
			if publicKeyID(friend.device.Public().(ed25519.PublicKey)) == party.FriendsDeviceID {
				friendSigner = friend.device
			}
		}
		action.FriendsSignature = b64.EncodeToString(ed25519.Sign(friendSigner, frame))
		action.CommunitySignature = b64.EncodeToString(ed25519.Sign(communityKeys[i], frame))
		var reply struct {
			Revision int64 `json:"revision"`
		}
		clients[i].post(ctx, map[string]any{"op": "recordSharedCommunityConsent",
			"sharedCommunityConsent": action}, &reply)
		if reply.Revision != 1 {
			t.Fatalf("consent revision %d = %d", i, reply.Revision)
		}
	}
	var result struct {
		Proof           relayCommonCommunityStoredProof `json:"proof"`
		HostAttestation relayCommunityClientAttestation `json:"hostAttestation"`
	}
	clients[0].post(ctx, map[string]any{"op": "proveCommonCommunityV3",
		"commonCommunity": stored}, &result)
	if !result.Proof.matchesRequest(stored) ||
		!result.HostAttestation.verifySignature(issuerPublic) ||
		result.HostAttestation.Head != hostHead {
		t.Fatalf("HTTPS proof did not bind pair and independent Host: %+v", result)
	}
	if got := strings.Join(hostOperations, ","); got != "beginRuntime,prepare,finalize,prepare,finalize,observe" {
		t.Fatalf("wrong independent Host transitions: %s", got)
	}
	beforeNoOp := hostHead
	noOpTx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	noOpPermit, err := access.VerifyDisclosureStrict(ctx, store.db, noOpTx)
	if err != nil {
		t.Fatal(err)
	}
	if err := access.CommitDisclosureStrict(ctx, store.db, noOpTx, noOpPermit); err != nil {
		t.Fatal(err)
	}
	if hostHead != beforeNoOp || len(hostOperations) != 6 {
		t.Fatal("no-op strict commit advanced Host authority")
	}
}

func bytesOf(value byte, length int) []byte { return bytes.Repeat([]byte{value}, length) }

func runCommonCommunityTwoElectronHTTPSHost(t *testing.T, ctx context.Context, electron, origin string,
	certificate []byte, scope relayCommunityAuthorityScope, issuer ed25519.PublicKey,
	policyRevision int64, policyDigest string, serverNowMs int64, request relayCommonCommunityRequest,
	friends [2]testMemberSigner, communityKeys [2]ed25519.PrivateKey,
	rosterProofs [2]relayRosterProof, directConsent *relayFanoutConsent) {
	t.Helper()
	parties := make([]map[string]any, 0, 2)
	for i, party := range [2]relayCommunityDisclosureParty{request.First, request.Second} {
		var friend testMemberSigner
		for _, candidate := range friends {
			if publicKeyID(candidate.device.Public().(ed25519.PublicKey)) == party.FriendsDeviceID {
				friend = candidate
			}
		}
		if friend.device == nil {
			t.Fatal("missing Friends device signer")
		}
		rootDER, err := x509.MarshalPKCS8PrivateKey(friend.root)
		if err != nil {
			t.Fatal(err)
		}
		deviceDER, err := x509.MarshalPKCS8PrivateKey(friend.device)
		if err != nil {
			t.Fatal(err)
		}
		communityDER, err := x509.MarshalPKCS8PrivateKey(communityKeys[i])
		if err != nil {
			t.Fatal(err)
		}
		var storageKey [32]byte
		if _, err := rand.Read(storageKey[:]); err != nil {
			t.Fatal(err)
		}
		parties = append(parties, map[string]any{
			"friendsProfileId":   party.FriendsProfileID,
			"friendsDeviceId":    party.FriendsDeviceID,
			"friendsRosterHead":  party.FriendsRosterHead,
			"grantId":            party.GrantID,
			"communityProfileId": party.CommunityProfileID,
			"communityDeviceId":  party.CommunityDeviceID,
			"friendsRootKey":     rootDER,
			"friendsDeviceKey":   deviceDER,
			"communityDeviceKey": communityDER,
			"storageKey":         base64.RawURLEncoding.EncodeToString(storageKey[:]),
		})
		clear(storageKey[:])
	}
	pin := sha256.Sum256(certificate)
	input, err := json.Marshal(map[string]any{
		"origin": origin, "certPem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate})),
		"fingerprint": hex.EncodeToString(pin[:]), "scope": scope,
		"serverNowMs":   serverNowMs,
		"directConsent": directConsent,
		"hostPublicKey": base64.RawURLEncoding.EncodeToString(issuer),
		"policy":        map[string]any{"revision": policyRevision, "digest": policyDigest},
		"parties":       parties,
	})
	if err != nil {
		t.Fatal(err)
	}
	var independentInputs [2][]byte
	if os.Getenv("PAWTALK_QUALIFY_V38_INDEPENDENT_PROCESSES") == "1" {
		for i := range parties {
			peer := parties[1-i]
			var localRoster, peerRoster relayRosterProof
			for _, proof := range rosterProofs {
				if verifiedTestRelayRoster(t, proof).profileID == parties[i]["friendsProfileId"] {
					localRoster = proof
				}
				if verifiedTestRelayRoster(t, proof).profileID == peer["friendsProfileId"] {
					peerRoster = proof
				}
			}
			var nextLocalRoster *relayRosterProof
			if i == 1 {
				next := signTestRelayRoster(t, friends[i].root, friends[i].device,
					verifiedTestRelayRoster(t, localRoster), time.UnixMilli(serverNowMs))
				nextLocalRoster = &next
			}
			independentInputs[i], err = json.Marshal(map[string]any{
				"origin": origin, "certPem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate})),
				"fingerprint": hex.EncodeToString(pin[:]), "scope": scope,
				"serverNowMs": serverNowMs, "hostPublicKey": base64.RawURLEncoding.EncodeToString(issuer),
				"directConsent": directConsent,
				"policy":        map[string]any{"revision": policyRevision, "digest": policyDigest},
				"role":          i, "local": parties[i], "localRoster": localRoster, "peerRoster": peerRoster,
				"nextLocalRoster": nextLocalRoster,
				"peer": map[string]any{
					"friendsProfileId": peer["friendsProfileId"], "friendsDeviceId": peer["friendsDeviceId"],
					"friendsRosterHead":  peer["friendsRosterHead"],
					"communityProfileId": peer["communityProfileId"], "communityDeviceId": peer["communityDeviceId"],
					"friendsRootPublic": base64.RawURLEncoding.EncodeToString(friends[1-i].root.Public().(ed25519.PublicKey)),
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer clear(independentInputs[i])
		}
	}
	for _, party := range parties {
		for _, field := range []string{"friendsRootKey", "friendsDeviceKey", "communityDeviceKey"} {
			clear(party[field].([]byte))
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	defer clear(input)
	if os.Getenv("PAWTALK_QUALIFY_V38_INDEPENDENT_PROCESSES") == "1" {
		runCommonCommunityIndependentElectronHTTPSHost(t, ctx, electron, independentInputs)
		return
	}
	script, err := filepath.Abs(filepath.Join("..", "client", "windows", "tests", "friends-common-community-native.cjs"))
	if err != nil {
		t.Fatal(err)
	}
	childCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	command := exec.CommandContext(childCtx, electron, script)
	command.WaitDelay = 3 * time.Second
	hideWindow(command)
	command.Env = append(os.Environ(), "PAWTALK_TEST_COMMON_COMMUNITY_DIRECTORY="+t.TempDir())
	command.Stdin = bytes.NewReader(input)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	output, err := command.Output()
	if err != nil {
		t.Fatalf("two protected Electron clients: %v\n%s\n%s", err, output, stderr.String())
	}
	var result struct {
		Status   string `json:"status"`
		Profiles int    `json:"profiles"`
		Revoked  bool   `json:"revoked"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(output), &result); err != nil ||
		result.Status != "native-v38-host-https" || result.Profiles != 2 || !result.Revoked {
		t.Fatalf("two protected Electron clients returned %+v: %v\n%s\n%s", result, err, output, stderr.String())
	}
}

func runCommonCommunityIndependentElectronHTTPSHost(t *testing.T, ctx context.Context, electron string,
	inputs [2][]byte) {
	t.Helper()
	script, err := filepath.Abs(filepath.Join("..", "client", "windows", "tests", "friends-common-community-native.cjs"))
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	childCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	type result struct {
		Status  string `json:"status"`
		Role    int    `json:"role"`
		PID     int    `json:"pid"`
		Revoked bool   `json:"revoked"`
	}
	type completed struct {
		index      int
		result     result
		err        error
		diagnostic string
	}
	finished := make(chan completed, 2)
	for i := 0; i < 2; i++ {
		go func(index int) {
			command := exec.CommandContext(childCtx, electron, script)
			command.WaitDelay = 3 * time.Second
			hideWindow(command)
			command.Env = append(os.Environ(), "PAWTALK_TEST_COMMON_COMMUNITY_DIRECTORY="+directory,
				"PAWTALK_TEST_COMMON_COMMUNITY_ROLE="+string(rune('0'+index)))
			command.Stdin = bytes.NewReader(inputs[index])
			var diagnostics bytes.Buffer
			command.Stderr = &diagnostics
			output, err := command.Output()
			var parsed result
			if err == nil {
				err = json.Unmarshal(bytes.TrimSpace(output), &parsed)
			}
			finished <- completed{index, parsed, err, diagnostics.String()}
		}(i)
	}
	var results [2]result
	var failures []string
	for range 2 {
		one := <-finished
		if one.err != nil || one.result.Status != "independent-v38-host-https" ||
			one.result.Role != one.index || !one.result.Revoked {
			failures = append(failures, fmt.Sprintf("V38 independent client %d: %+v, %v\n%s",
				one.index, one.result, one.err, one.diagnostic))
		}
		results[one.index] = one.result
	}
	if len(failures) > 0 {
		t.Fatal(strings.Join(failures, "\n"))
	}
	if results[0].PID == results[1].PID {
		t.Fatal("V38 clients shared an Electron process")
	}
}

type v38HostHTTPDevice struct {
	t          *testing.T
	origin     string
	client     *http.Client
	transport  *http.Transport
	binding    [32]byte
	claim      relaySessionClaim
	scope      relaypolicy.FriendCodeScope
	key        ed25519.PrivateKey
	credential string
}

func newV38HostHTTPDevice(t *testing.T, origin string, pinned [32]byte,
	scope relaypolicy.FriendCodeScope, party relayCommunityDisclosureParty,
	key ed25519.PrivateKey) *v38HostHTTPDevice {
	t.Helper()
	device := &v38HostHTTPDevice{t: t, origin: origin, scope: scope, key: key,
		claim: relaySessionClaim{ProfileID: party.FriendsProfileID,
			DeviceID: party.FriendsDeviceID, RosterHead: party.FriendsRosterHead,
			Scopes: relayDirectReceive}}
	config := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		InsecureSkipVerify: true, // Exact fixture certificate pin below.
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) != 1 || sha256.Sum256(raw[0]) != pinned {
				return errors.New("Relay certificate pin mismatch")
			}
			return nil
		}}
	device.transport = &http.Transport{ForceAttemptHTTP2: false, MaxConnsPerHost: 1,
		MaxIdleConnsPerHost: 1, DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			secure := tls.Client(raw, config)
			if err := secure.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			device.binding, err = relayConnectionBinding(secure)
			if err != nil {
				_ = secure.Close()
				return nil, err
			}
			return secure, nil
		}}
	device.client = &http.Client{Transport: device.transport, Timeout: 5 * time.Second}
	return device
}

func (device *v38HostHTTPDevice) close() { device.transport.CloseIdleConnections() }

func (device *v38HostHTTPDevice) post(ctx context.Context, payload any, output any) {
	device.t.Helper()
	data, err := json.Marshal(payload)
	if err != nil {
		device.t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		device.origin+relayMailboxHTTPPath, bytes.NewReader(data))
	if err != nil {
		device.t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	if device.credential != "" {
		request.Header.Set("Authorization", "Bearer "+device.credential)
	}
	response, err := device.client.Do(request)
	if err != nil {
		device.t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 16<<10))
	if err != nil {
		device.t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		device.t.Fatalf("V38 HTTPS status %d: %s", response.StatusCode, body)
	}
	if err := json.Unmarshal(body, output); err != nil {
		device.t.Fatal(err)
	}
}

func (device *v38HostHTTPDevice) authenticate(ctx context.Context) {
	device.t.Helper()
	var begin struct {
		Challenge relayDeviceChallenge `json:"challenge"`
	}
	device.post(ctx, map[string]any{"op": "begin", "profileId": device.claim.ProfileID,
		"deviceId": device.claim.DeviceID, "rosterHead": device.claim.RosterHead,
		"scopes": device.claim.Scopes}, &begin)
	challenge := relaySessionChallenge{Scope: device.scope, RuntimeID: begin.Challenge.RuntimeID,
		Claim: device.claim, Nonce: begin.Challenge.Nonce, IssuedMS: begin.Challenge.IssuedMS,
		ExpiresMS: begin.Challenge.ExpiresMS, binding: device.binding}
	signature := signRelaySessionTestChallenge(device.t, challenge, device.key)
	var finish struct {
		Credential string `json:"credential"`
	}
	device.post(ctx, map[string]any{"op": "finish", "nonce": begin.Challenge.Nonce,
		"signature": signature}, &finish)
	if finish.Credential == "" {
		device.t.Fatal("Relay withheld device credential")
	}
	device.credential = finish.Credential
}
