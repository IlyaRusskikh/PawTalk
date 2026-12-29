//go:build linux || windows

package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type standaloneConsentFixtureHost struct {
	t                   *testing.T
	secret              [32]byte
	confirmed, prepared relayHostAuthorityHead
	observations        int
}

func (host *standaloneConsentFixtureHost) observe(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
	host.observations++
	if request.Head != host.confirmed {
		return relayHostObservationResponse{}, errRelayHostObservationDenied
	}
	return validRelayHostTestResponse(host.t, host.secret, request), nil
}

func (host *standaloneConsentFixtureHost) genesis(context.Context, relayHostObservationRequest) (relayHostObservationResponse, error) {
	return relayHostObservationResponse{}, errRelayHostObservationDenied
}

func (host *standaloneConsentFixtureHost) transition(_ context.Context, request relayHostTransitionRequest) (relayHostObservationResponse, error) {
	if request.Predecessor != host.confirmed {
		return relayHostObservationResponse{}, errRelayHostObservationDenied
	}
	switch request.Action {
	case relayHostPrepare:
		host.prepared = request.Successor
	case relayHostFinalize:
		if request.Successor != host.prepared {
			return relayHostObservationResponse{}, errRelayHostObservationDenied
		}
		host.confirmed = host.prepared
	default:
		return relayHostObservationResponse{}, errRelayHostObservationDenied
	}
	mac, err := request.mac(host.secret, relayHostTransitionResponseDomain)
	return relayHostObservationResponse{MAC: hex.EncodeToString(mac)}, err
}

func standaloneConsentFixturePolicy() standaloneRelayPolicy {
	queue := relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 512, MaxReservedBytes: 1024, MaxReservations: 4}
	return standaloneRelayPolicy{
		broker: &relayFriendRequestTestBroker{}, queue: queue, maxTTL: time.Minute, maxInFlight: 4,
		sessions: relaySessionLimits{MaxActive: 4, MaxPending: 4, ChallengeTTL: 10 * time.Second, SessionTTL: 30 * time.Second},
		friendRequest: &relayFriendRequestPolicy{resolutions: true, limits: queue, maxTTL: 90 * time.Second,
			issuance: &relaypolicy.FriendCodeLimits{MaxStoredCodes: 4, MaxUsesPerCode: 1, MaxLifetime: time.Minute}},
		signalPreKeys: &relaySignalPreKeyPolicy{maxTotal: 4, maxPerDevice: 2},
		directConsent: &standaloneRelayDirectConsentPolicy{maxOffers: 2, limits: relayDirectConsentLimits{
			maxPairs: 2, challengeTTL: 30 * time.Second, maxLease: time.Minute, policy: strings.Repeat("b", 64),
		}},
	}
}

func TestRelayBrokerBudgetPlanHasStableStreamAndRejectsChangedPolicy(t *testing.T) {
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	policy := standaloneRelayPolicy{
		queue: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, DeviceBrokerBudget: &relaypolicy.DeviceMailboxBrokerBudget{
			MaxRecords: 8, MaxBytes: 4096, PayloadOverheadBytes: relayBrokerMinPayloadCharge,
			MarkerBytes: relayBrokerMinMarkerCharge}},
		friendRequest: &relayFriendRequestPolicy{resolutions: true, limits: relaypolicy.FriendRequestQueueLimits{
			MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 2, MaxRetainedReservations: 4}},
	}
	first, contact, err := relayBrokerBudgetPlan(scope, policy)
	if err != nil || contact == nil || first.StreamID == "" || policy.queue.DeviceBrokerBudget.StreamID != "" {
		t.Fatalf("first budget plan changed launch policy or lost the stream: %+v, %+v, %v", first, contact, err)
	}
	second, repeatContact, err := relayBrokerBudgetPlan(scope, policy)
	if err != nil || second != first || *repeatContact != *contact {
		t.Fatalf("same scope and launch policy changed budget plan: %+v, %+v, %v", second, repeatContact, err)
	}
	policy.queue.DeviceBrokerBudget.StreamID = strings.Repeat("f", 64)
	if _, _, err := relayBrokerBudgetPlan(scope, policy); err == nil {
		t.Fatal("foreign broker stream accepted")
	}
	policy.queue.DeviceBrokerBudget.StreamID = ""
	policy.queue.DeviceBrokerBudget.PayloadOverheadBytes = 1
	if _, _, err := relayBrokerBudgetPlan(scope, policy); err == nil {
		t.Fatal("undersized physical overhead accepted")
	}
	policy.queue.DeviceBrokerBudget.PayloadOverheadBytes = relayBrokerMinPayloadCharge
	policy.friendRequest.limits.MaxReservedBytes = 1
	if _, _, err := relayBrokerBudgetPlan(scope, policy); err == nil {
		t.Fatal("invalid first-contact budget accepted")
	}
}

func TestStandaloneRelayRetentionIsBoundedBeforeHostStartup(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*standaloneRelayPolicy)
		valid  bool
	}{
		{"standard thirty days", func(p *standaloneRelayPolicy) { p.maxTTL = relayMaximumRetention }, true},
		{"short operator policy", func(p *standaloneRelayPolicy) { p.maxTTL = 24 * time.Hour }, true},
		{"missing policy", func(p *standaloneRelayPolicy) { p.maxTTL = 0 }, false},
		{"over thirty days", func(p *standaloneRelayPolicy) { p.maxTTL = relayMaximumRetention + time.Millisecond }, false},
		{"sub-millisecond policy", func(p *standaloneRelayPolicy) { p.maxTTL = time.Microsecond }, false},
		{"fractional millisecond policy", func(p *standaloneRelayPolicy) { p.maxTTL += time.Microsecond }, false},
		{"overlong friend request", func(p *standaloneRelayPolicy) { p.friendRequest.maxTTL = relayMaximumRetention + time.Millisecond }, false},
		{"overlong attachment", func(p *standaloneRelayPolicy) {
			p.attachments = &standaloneRelayAttachmentPolicy{
				limits: relaypolicy.AttachmentLimits{MaxTTL: p.maxTTL + time.Millisecond},
			}
		}, false},
		{"bounded attachment", func(p *standaloneRelayPolicy) {
			p.attachments = &standaloneRelayAttachmentPolicy{
				limits: relaypolicy.AttachmentLimits{MaxTTL: p.maxTTL},
			}
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := standaloneConsentFixturePolicy()
			tc.change(&policy)
			if got := policy.validRetention(); got != tc.valid {
				t.Fatalf("validRetention() = %v, want %v", got, tc.valid)
			}
			if tc.valid {
				return
			}
			binding, _, _, _ := relayHostObservationFixture()
			_, _, err := prepareStandaloneRelay(t.Context(), nil, binding, "", [32]byte{}, &standaloneConsentFixtureHost{}, policy)
			if !errors.Is(err, errRelayHostObservationDenied) {
				t.Fatalf("invalid retention reached Host startup: %v", err)
			}
		})
	}
}

func TestStandaloneRelayOwnerRejectsInvalidConsentPolicyBeforeStartup(t *testing.T) {
	for _, tc := range []struct {
		name        string
		breakPolicy func(*standaloneRelayPolicy)
	}{
		{"offer cap absent", func(p *standaloneRelayPolicy) { p.directConsent.maxOffers = 0 }},
		{"offer cap above authority bound", func(p *standaloneRelayPolicy) { p.directConsent.maxOffers = relayStartupMaxAuthorityRows + 1 }},
		{"pair bound absent", func(p *standaloneRelayPolicy) { p.directConsent.limits.maxPairs = 0 }},
		{"policy digest absent", func(p *standaloneRelayPolicy) { p.directConsent.limits.policy = "" }},
		{"challenge too long", func(p *standaloneRelayPolicy) { p.directConsent.limits.challengeTTL = p.directConsent.limits.maxLease }},
		{"friend request policy absent", func(p *standaloneRelayPolicy) { p.friendRequest = nil }},
		{"response capability disabled", func(p *standaloneRelayPolicy) { p.friendRequest.resolutions = false }},
		{"prekey policy absent", func(p *standaloneRelayPolicy) { p.signalPreKeys = nil }},
		{"preview without gallery", func(p *standaloneRelayPolicy) { p.directConsent.filePreviewCapability = true }},
		{"alternate route authority supplied", func(p *standaloneRelayPolicy) { p.directRoute = authorizeStoredRelayDirectRoute }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := standaloneConsentFixturePolicy()
			tc.breakPolicy(&policy)
			binding, _, _, _ := relayHostObservationFixture()
			// Nil store/fixture host would fail at a later boundary. The policy
			// error must be returned before either could be used.
			_, _, err := prepareStandaloneRelay(t.Context(), nil, binding, "", [32]byte{}, &standaloneConsentFixtureHost{}, policy)
			if !errors.Is(err, errRelayHostObservationDenied) {
				t.Fatalf("unexpected startup result: %v", err)
			}
		})
	}
}

func TestStandaloneRelayEmbeddedBrokerPinsBudgetBeforeOpeningMailbox(t *testing.T) {
	ctx := t.Context()
	fixture := newRelayRosterTestFixture(t)
	binding := testRelayStartupBinding(fixture)
	initial := testRelayAuthorityDigest(t, fixture, startupRelayAuthority(fixture.store, binding), nil)
	_, _, secret, _ := relayHostObservationFixture()
	head := relayHostAuthorityHead{Revision: 1, Operation: strings.Repeat("a", 64), Digest: initial}
	if _, err := fixture.store.db.ExecContext(ctx, `INSERT INTO relay_server_authority (id,relay_id,generation_id,revision,operation,digest)
		VALUES (1,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID, head.Revision, head.Operation, head.Digest); err != nil {
		t.Fatal(err)
	}
	_, budget := testEmbeddedRelayBrokerConfig(t, "b")
	budget.StreamID = "" // bound to the actual Manager-verified scope at startup
	policy := standaloneConsentFixturePolicy()
	policy.broker = nil
	policy.friendRequest = nil
	policy.directConsent = nil
	policy.authorize = func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, relaySessionClaim, relayRequestScope, time.Time) (relaySessionAuthority, error) {
		return relaySessionAuthority{}, errRelaySessionDenied
	}
	policy.directRoute = authorizeStoredRelayDirectRoute
	policy.embeddedBroker = true
	policy.queue.DeviceBrokerBudget = &budget
	// A full member reservation leaves zero external seats. It may deny an
	// external redemption, but must not prevent the managed Relay from opening.
	policy.operatorAccess = &relaypolicy.AdmissionPolicy{Capacity: relaypolicy.Capacity{TotalProfiles: 50, ReservedMembers: 50},
		Grants: relaypolicy.GrantLimits{ActivePerProfile: 2, ActivePerIssuer: 2, StoredRecords: 20, MaxLifetime: time.Hour}}
	policy.invitePolicy = &relayInvitationPolicy{maxStored: 20, maxOutstandingPerIssuer: 2,
		maxLifetime: time.Hour, maxRosterWindow: time.Hour,
		rates: relayRequestRateLimits{authTotal: 50, authIP: 50, contactTotal: 10, newProfile: 2, newDevice: 2}}
	directory := t.TempDir()
	openCount, closeCount := 0, 0
	var broker *embeddedRelayBroker
	policy.openEmbeddedPayload = func(scope relaypolicy.FriendCodeScope) (standaloneRelayEmbeddedPayload, error) {
		if scope != fixture.scope {
			t.Fatal("payload opened for a foreign scope")
		}
		openCount++
		return standaloneRelayEmbeddedPayload{brokerDir: directory, close: func() {
			if broker != nil && broker.server != nil {
				t.Error("payload lease released before broker shutdown")
			}
			closeCount++
		}}, nil
	}
	host := &standaloneConsentFixtureHost{t: t, secret: secret}
	start := func(policy standaloneRelayPolicy) (*relayMailboxHTTPHandler, func(), error) {
		return prepareStandaloneRelay(ctx, fixture.store, binding, "", secret, host, policy)
	}
	requireDenied := func(policy standaloneRelayPolicy, wantOpens int) {
		t.Helper()
		handler, stop, err := start(policy)
		if stop != nil {
			stop()
		}
		if err == nil || handler != nil || openCount != wantOpens || closeCount != wantOpens {
			t.Fatalf("unsafe or leaked startup: handler=%t err=%v opens=%d closes=%d", handler != nil, err, openCount, closeCount)
		}
	}
	requireDenied(policy, 0)
	host.confirmed = head
	unsupported := policy
	unsupported.friendRequest = standaloneConsentFixturePolicy().friendRequest
	unsupported.friendRequest.limits.MaxEnvelopeBytes = unsupported.friendRequest.limits.MaxReservedBytes + 1
	requireDenied(unsupported, 0)
	unsupported = policy
	unsupported.checkpoint = &relayCheckpointWirePolicy{}
	requireDenied(unsupported, 0)

	handler, stop, err := start(policy)
	if err != nil {
		t.Fatal(err)
	}
	broker = handler.mailbox.broker.(*embeddedRelayBroker)
	if host.confirmed.Revision != head.Revision+1 || host.confirmed.Digest == head.Digest ||
		!embeddedRelayBrokerLocal(broker.server) || budget.StreamID != "" {
		t.Error("startup did not pin the exact private policy in host authority")
	}
	key := relayJetStreamTestKey("standalone embedded owner persistence")
	ciphertext := []byte("test ciphertext")
	if err := broker.PutIfAbsent(ctx, key, ciphertext, time.Now().Add(time.Minute).Truncate(time.Millisecond)); err != nil {
		stop()
		t.Fatal(err)
	}
	stop()

	handler, stop, err = start(policy)
	if err != nil {
		t.Fatal(err)
	}
	broker = handler.mailbox.broker.(*embeddedRelayBroker)
	persisted, lookupErr := broker.Lookup(ctx, key)
	stop()
	if lookupErr != nil || persisted == nil || host.confirmed.Revision != head.Revision+1 {
		t.Fatalf("reopen lost exact stream or changed authority: %v", lookupErr)
	}
	changedBudget := budget
	changedBudget.MaxRecords++
	changed := policy
	changed.queue.DeviceBrokerBudget = &changedBudget
	requireDenied(changed, 2)
	changed = policy
	changed.friendRequest = standaloneConsentFixturePolicy().friendRequest
	requireDenied(changed, 2) // a device-only generation cannot be retrofitted
	directory = t.TempDir()
	requireDenied(policy, 3) // pinned policy cannot recreate a missing stream
	if _, err := fixture.store.db.ExecContext(ctx, "DELETE FROM relay_device_mailbox_broker_budget"); err != nil {
		t.Fatal(err)
	}
	requireDenied(policy, 3) // a SQLite-only rollback must fail before touching payload
}

func TestStandaloneRelayQualifiedOwnerUsesAndReleasesConfiguredWriter(t *testing.T) {
	ctx := t.Context()
	store := testMembershipStore(t)
	store.protectedBinding = strings.Repeat("1", 64)
	foreign := testMembershipStore(t)
	room := t.TempDir()
	makeHandler := func(writer *membershipStore) *relayMailboxHTTPHandler {
		return newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: &relayAuthorityGate{
			authority: relayAuthorityDatabase{db: writer.db}, runtime: &relaySessionRuntime{store: writer},
		}}, 1).(*relayMailboxHTTPHandler)
	}
	for _, test := range []struct {
		name   string
		writer *membershipStore
		accept bool
	}{
		{name: "same writer", writer: store, accept: true},
		{name: "foreign database", writer: foreign},
		{name: "same DB but different effect fence", writer: &membershipStore{db: store.db}},
	} {
		t.Run(test.name, func(t *testing.T) {
			called, closed := 0, 0
			handler := makeHandler(test.writer)
			owner := func(ctx context.Context, selected *membershipStore, directory string) (*relayMailboxHTTPHandler, func(), error) {
				if ctx.Err() != nil || selected != store || directory != room {
					t.Fatal("configured owner did not receive the loaded permanent runtime")
				}
				called++
				return handler, func() { closed++ }, nil
			}
			selected, closeRelay, err := prepareStandaloneRelayForOwner(ctx, store, room, owner)
			if !test.accept {
				if selected != nil || closeRelay != nil || !errors.Is(err, errRelayHostObservationDenied) || called != 1 || closed != 1 {
					t.Fatalf("wrong writer was exposed or leaked: called=%d closed=%d err=%v", called, closed, err)
				}
				return
			}
			if selected != handler || closeRelay == nil || err != nil || called != 1 || closed != 0 {
				t.Fatalf("qualified owner was lost: called=%d closed=%d err=%v", called, closed, err)
			}
			closeRelay()
			if closed != 1 {
				t.Fatal("configured mailbox leaked its owner resources")
			}
		})
	}
	legacy := testMembershipStore(t)
	if _, _, err := prepareStandaloneRelayForOwner(ctx, legacy, room, func(context.Context, *membershipStore, string) (*relayMailboxHTTPHandler, func(), error) {
		t.Fatal("legacy runtime invoked the Relay owner")
		return nil, nil, nil
	}); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("legacy runtime reached Relay composition: %v", err)
	}
}

func TestStandaloneRelayOwnerReopensDurableConsentOverTLS(t *testing.T) {
	ctx := t.Context()
	fixture := newRelayRosterTestFixture(t)
	fixture.now = time.Now()
	policy := standaloneConsentFixturePolicy()
	const firstGrant, secondGrant = "standalone-first", "standalone-second"
	grants := make(map[string]string, 2)
	prepare := func(signer testMemberSigner, grant string) relayDirectRoutePairParticipant {
		proof := signTestRelayRoster(t, signer.root, signer.device, verifiedRelayRoster{}, fixture.now)
		roster := verifiedTestRelayRoster(t, proof)
		issueRelayRosterTestGrant(t, fixture, grant, roster.profileID)
		observeTestRelayRoster(t, fixture, roster.profileID, proof, relayRosterAccepted, nil)
		grants[roster.profileID] = grant
		return relayDirectRoutePairParticipant{Device: relayDirectRoutePairDevice{roster.profileID, proof.Approval.WriterDevice},
			GrantID: grant, RosterHead: roster.head}
	}
	firstKeys, secondKeys := newTestMemberSigner(71), newTestMemberSigner(72)
	first, second := prepare(firstKeys, firstGrant), prepare(secondKeys, secondGrant)
	policy.authorize = relayRosterSessionAuthority(func(_ context.Context, _ membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
		claim relaySessionClaim, required relayRequestScope, now time.Time) (relayRosterSessionWindow, error) {
		grant := grants[claim.ProfileID]
		if scope != fixture.scope || grant == "" || required != relayDirectConsentSessionScopes {
			return relayRosterSessionWindow{}, errRelaySessionDenied
		}
		return relayRosterSessionWindow{Scope: scope, GrantID: grant, Head: claim.RosterHead, Allowed: required,
			ExpiresMS: now.Add(time.Minute).UnixMilli()}, nil
	})
	binding := testRelayStartupBinding(fixture)
	initial := testRelayAuthorityDigest(t, fixture, startupRelayAuthority(fixture.store, binding), nil)
	_, _, secret, _ := relayHostObservationFixture()
	host := &standaloneConsentFixtureHost{t: t, secret: secret,
		confirmed: relayHostAuthorityHead{Revision: 1, Operation: strings.Repeat("a", 64), Digest: initial}}
	if _, err := fixture.store.db.ExecContext(ctx, `INSERT INTO relay_server_authority (id,relay_id,generation_id,revision,operation,digest)
		VALUES (1,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID, host.confirmed.Revision, host.confirmed.Operation, initial); err != nil {
		t.Fatal(err)
	}
	start := func(selected standaloneRelayPolicy) (*relayMailboxHTTPHandler, func()) {
		t.Helper()
		handler, stop, err := prepareStandaloneRelay(ctx, fixture.store, binding, "", secret, host, selected)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
		return handler, stop
	}
	open := func(handler *relayMailboxHTTPHandler, actor relayDirectRoutePairParticipant, keys ed25519.PrivateKey, capability, siblingCapability string) *relayAttachmentHTTPTestPeer {
		t.Helper()
		peer := startRelayAttachmentHTTPTestServer(t, handler)(ctx)
		base := &managedAttachmentTestFixture{relaySessionTestFixture: fixture}
		headers := signInRelayAttachmentHTTPTestPeer(t, ctx, peer, base, actor.Device.ProfileID, actor.Device.DeviceID, relayDirectConsentSessionScopes, keys, "")
		if headers.Get("PawTalk-Direct-Consent") != capability || headers.Get("PawTalk-Direct-Consent-Issue") != capability {
			t.Fatalf("unexpected standalone consent capabilities: %v", headers)
		}
		for _, name := range [...]string{"PawTalk-Sibling-Consent", "PawTalk-Consent-Signal-Identity", "PawTalk-Consent-PreKey", "PawTalk-Consent-Receipt"} {
			if got := headers.Get(name); got != siblingCapability {
				t.Fatalf("standalone capability %s = %q, want %q", name, got, siblingCapability)
			}
		}
		return peer
	}
	siblingPolicy := func(sibling relaySiblingConsentHTTPPolicy) standaloneRelayPolicy {
		selected := policy
		consent := *policy.directConsent
		consent.sibling = &sibling
		selected.directConsent = &consent
		return selected
	}
	for _, sibling := range [...]relaySiblingConsentHTTPPolicy{
		{collectionTTL: time.Second},
		{maxCollections: relaySiblingCollectionMaximum + 1, collectionTTL: time.Second},
		{maxCollections: 2, collectionTTL: time.Microsecond},
		{maxCollections: 2, collectionTTL: policy.directConsent.limits.maxLease + time.Millisecond},
	} {
		handler, stop, err := prepareStandaloneRelay(ctx, fixture.store, binding, "", secret, host, siblingPolicy(sibling))
		if handler != nil || stop != nil || !errors.Is(err, errRelayHostObservationDenied) || host.observations != 0 {
			t.Fatalf("partial sibling policy reached the host: %+v, %v", sibling, err)
		}
	}
	disabled := policy
	disabled.directConsent, disabled.directRoute = nil, authorizeStoredRelayDirectRoute
	old, stopOld := start(disabled)
	open(old, first, firstKeys.device, "", "")
	stopOld()
	handler, stop := start(policy)
	open(handler, first, firstKeys.device, "1", "")
	terms := relayDirectConsentTerms{route: relayVerifiedDirectRoutePairConsent{Scope: fixture.scope, First: first, Second: second,
		ExpiresAtMS: fixture.now.Add(time.Minute).UnixMilli(), PolicyExpiresAtMS: fixture.now.Add(time.Minute).UnixMilli()},
		challenge: strings.Repeat("9", 64), challengeExpires: fixture.now.Add(25 * time.Second).UnixMilli()}
	if first.Device.ProfileID > second.Device.ProfileID {
		terms.route.First, terms.route.Second = second, first
	}
	offer := testDirectConsentOffer(t, relayDirectConsentPublisher{limits: policy.directConsent.limits}, terms)
	_, err := handler.mailbox.gate.change(ctx, strings.Repeat("c", 64), func(ctx context.Context, tx *sql.Tx) error {
		_, err := storeRelayDirectConsentOffer(ctx, tx, offer.Key, terms, offer.Digest, policy.directConsent.maxOffers, fixture.now)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	stop()
	binding.RuntimeID = strings.Repeat("4", 32)
	qualified := siblingPolicy(relaySiblingConsentHTTPPolicy{maxCollections: 2, collectionTTL: 5 * time.Second})
	capacity := relaypolicy.Capacity{TotalProfiles: 1, ReservedMembers: 1}
	qualified.enrollment = &relayEnrollmentHTTPPolicy{intentTTL: time.Second, grantTTL: time.Minute,
		maxPending: 2, maxPerSession: 1, admission: testRelayAdmissionPolicy(capacity)}
	reopened, stopReopened := start(qualified)
	if configured := reopened.mailbox.admissionCapacity; configured == nil || *configured != capacity ||
		reopened.enrollment == nil || reopened.enrollment == qualified.enrollment || reopened.enrollment.admission.Capacity != capacity {
		t.Fatal("runtime status did not receive the exact snapshotted admission policy")
	}
	peer := open(reopened, first, firstKeys.device, "1", "1")
	var response relayDirectConsentIssueReply
	readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, map[string]any{
		"op": "issueDirectConsent", "requesterId": offer.Key.RequesterID, "requestId": offer.Key.RequestID,
	}), http.StatusOK, &response)
	if response.Digest != offer.Digest || response.PeerProfileID != second.Device.ProfileID || response.PeerDeviceID != second.Device.DeviceID {
		t.Fatalf("restarted standalone owner changed the durable offer: %+v", response)
	}
	stopReopened()
	previewPolicy := qualified
	previewConsent := *qualified.directConsent
	previewConsent.fileGalleryCapability, previewConsent.filePreviewCapability = true, true
	previewPolicy.directConsent = &previewConsent
	previewFiles, _ := openManagedAttachmentTestLease(t, t.TempDir(), fixture.scope)
	previewPolicy.attachments = &standaloneRelayAttachmentPolicy{files: previewFiles, limits: relaypolicy.AttachmentLimits{
		MaxAttachmentBytes: 64, MaxReservedBytes: 128, MaxReservations: 2, MaxRetainedReservations: 4,
		MaxSenderReservedBytes: 64, MaxSenderReservations: 1, MaxSenderRetained: 2, MaxTTL: time.Minute,
	}}
	preview, stopPreview := start(previewPolicy)
	if !preview.mailbox.filePreviewCapabilityHTTPEnabled() {
		t.Fatal("qualified owner lost the requested preview capability")
	}
	if err := preview.mailbox.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return requireRelayFilePreviewCapabilitySchema(ctx, tx)
	}); err != nil {
		t.Fatalf("qualified owner did not initialize preview storage: %v", err)
	}
	stopPreview()
	if _, err := fixture.store.db.ExecContext(ctx, "DROP TABLE main.relay_consent_signal_receipts"); err != nil {
		t.Fatal(err)
	}
	if handler, stop, err := prepareStandaloneRelay(ctx, fixture.store, binding, "", secret, host, qualified); handler != nil || stop != nil ||
		!errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("owner accepted sibling bootstrap without the receipt table: %v", err)
	}
	legacy, _ := start(policy)
	open(legacy, first, firstKeys.device, "1", "")
}
