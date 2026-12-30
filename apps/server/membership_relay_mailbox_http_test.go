package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayMailboxHTTPClientDevice struct {
	Expected  relaySessionClientExpectation `json:"expected"`
	DeviceKey []byte                        `json:"deviceKey"`
}

type relayFriendCodeClientAuthority struct {
	GrantID          string           `json:"grantId"`
	GrantExpiresAtMS int64            `json:"grantExpiresAtMs"`
	Roster           relayRosterProof `json:"roster"`
	RootKey          []byte           `json:"rootKey,omitempty"`
	Directory        string           `json:"directory,omitempty"`
}

func TestRelayMailboxReleaseSessionRequestHasNoAuthorityFields(t *testing.T) {
	valid, err := readRelayMailboxHTTPRequest(strings.NewReader(`{"op":"releaseSession"}`))
	if err != nil || valid.op != "releaseSession" {
		t.Fatalf("exact release request = (%+v, %v)", valid, err)
	}
	for _, body := range []string{
		`{"op":"releaseSession","profileId":"other"}`,
		`{"op":"releaseSession","nonce":"other"}`,
		`{"op":"releaseSession","op":"releaseSession"}`,
	} {
		if _, err := readRelayMailboxHTTPRequest(strings.NewReader(body)); !errors.Is(err, errRelaySessionDenied) {
			t.Fatalf("release accepted extra authority field %q: %v", body, err)
		}
	}
}

func TestRelayMailboxNodeClientHTTPS(t *testing.T) {
	testRelayMailboxNodeClientHTTPS(t, false, "")
}

func TestRelayFriendRequestNodeClientHTTPS(t *testing.T) {
	testRelayMailboxNodeClientHTTPS(t, true, "issue")
}

func TestRelayPreKeyClaimFinalizeFailureNodeClientHTTPS(t *testing.T) {
	testRelayMailboxNodeClientHTTPS(t, true, "claim")
}

func TestRelayAddressedFriendCleanupNodeClientHTTPS(t *testing.T) {
	testRelayMailboxNodeClientHTTPS(t, true, "")
}

func testRelayMailboxNodeClientHTTPS(t *testing.T, friendRequest bool, failFinal string) {
	t.Helper()
	testRelayMailboxClientHTTPS(t, friendRequest, failFinal, "")
}

func testRelayMailboxClientHTTPS(t *testing.T, friendRequest bool, failFinal, electron string) {
	t.Helper()
	testRelayMailboxClientHTTPSWithConsent(t, friendRequest, failFinal, electron, false, "", "")
}

func testRelayMailboxClientHTTPSWithConsent(t *testing.T, friendRequest bool, failFinal, electron string,
	bilateralConsent bool, revocationMode, nativeHistoryMode string,
) {
	t.Helper()
	revokeConsent := revocationMode != ""
	typingNative := nativeHistoryMode == "typing"
	historyDirect := nativeHistoryMode != "" && !typingNative
	embeddedLive := nativeHistoryMode == "embedded-live" || nativeHistoryMode == "interactive-sibling"
	ownBootstrap := os.Getenv("PAWTALK_QUALIFY_FIRST_CONTACT_OWN_BOOTSTRAP") == "1"
	historyRecovery := nativeHistoryMode == "recover"
	recoverAfterExpiry := nativeHistoryMode == "attachments-recovery"
	historyFiles := nativeHistoryMode == "attachments" || recoverAfterExpiry
	historyInteractive := nativeHistoryMode == "interactive" || nativeHistoryMode == "interactive-sibling"
	var historyProfile string
	var candidateRelay map[string]any
	qualifiedStandby := os.Getenv("PAWTALK_QUALIFY_NORMAL_STANDBY") == "1"
	if nativeHistoryMode == "profile" || nativeHistoryMode == "profile-incomplete" {
		historyProfile = nativeHistoryMode
	}
	if nativeHistoryMode == "profile-candidate-consent" {
		historyProfile = "profile"
	}
	fanoutInteractive := nativeHistoryMode == "fanout-interactive"
	fanoutReadReceipts := nativeHistoryMode == "fanout-read-receipts"
	fanoutRecoverReceipt := nativeHistoryMode == "fanout-recover-receipt"
	fanoutAlternateRetained := nativeHistoryMode == "fanout-alternate-retained"
	fanoutAlternate := nativeHistoryMode == "fanout-alternate" || fanoutAlternateRetained
	fanoutCollectSibling := nativeHistoryMode == "fanout-collect" || fanoutRecoverReceipt || fanoutAlternate
	historyFanout := nativeHistoryMode == "fanout" || fanoutCollectSibling || fanoutInteractive || fanoutReadReceipts
	var node string
	if electron == "" {
		var err error
		node, err = exec.LookPath("node")
		if err != nil {
			t.Skip("Node is not installed; run Relay mailbox HTTPS verification on the Client verification host")
		}
	}
	timeout := 30 * time.Second
	if historyRecovery {
		timeout = 40 * time.Second
	}
	if historyFiles || historyInteractive || historyFanout || embeddedLive {
		timeout = 55 * time.Second
	}
	if ownBootstrap {
		timeout = 160 * time.Second
	}
	if nativeHistoryMode == "interactive-sibling" {
		timeout = 240 * time.Second
	}
	if historyProfile != "" || os.Getenv("PAWTALK_QUALIFY_TEXT_RETRY") == "1" || os.Getenv("PAWTALK_QUALIFY_TEXT_MUTATION") == "1" || os.Getenv("PAWTALK_QUALIFY_SHARED_PINS") == "1" {
		timeout = 100 * time.Second
	}
	if typingNative {
		timeout = 100 * time.Second
	}
	if os.Getenv("PAWTALK_QUALIFY_LIFECYCLE_FRESHNESS") == "1" {
		timeout = 120 * time.Second
	}
	if os.Getenv("PAWTALK_QUALIFY_PEER_CLOSURE") == "1" {
		timeout = 130 * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	fixture := newRelayRosterTestFixture(t)
	now := time.Now().Truncate(time.Millisecond)
	var directory string
	clock := time.Now
	const clockAdvance = 30 * time.Second
	if historyRecovery {
		directory = t.TempDir()
		advanced := filepath.Join(directory, "advance-clock")
		clock = func() time.Time {
			current := time.Now()
			if _, err := os.Stat(advanced); err == nil {
				return current.Add(clockAdvance)
			}
			return current
		}
	}
	fixture.now = now
	scope := fixture.scope
	sender, recipient, sibling := newTestMemberSigner(61), newTestMemberSigner(62), newTestMemberSigner(63).device
	senderProof := signTestRelayRoster(t, sender.root, sender.device, verifiedRelayRoster{}, now)
	recipientDevices := []ed25519.PrivateKey{sibling}
	if historyProfile == "profile" {
		recipientDevices = nil
	}
	recipientProof := signTestRelayRoster(t, recipient.root, recipient.device, verifiedRelayRoster{}, now, recipientDevices...)
	if nativeHistoryMode == "profile-candidate-consent" {
		candidateRelay = newNativeDisclosedCandidateRelay(t, ctx, now, senderProof, recipientProof)
	}
	senderRoster, recipientRoster := verifiedTestRelayRoster(t, senderProof), verifiedTestRelayRoster(t, recipientProof)
	const senderGrantID, recipientGrantID, foreignGrantID = "https-sender-grant", "https-recipient-grant", "https-foreign-grant"
	foreign := newTestMemberSigner(64)
	foreignProof := signTestRelayRoster(t, foreign.root, foreign.device, verifiedRelayRoster{}, now)
	foreignRoster := verifiedTestRelayRoster(t, foreignProof)
	route := relayDirectRoutePermission{
		SenderID: senderRoster.profileID, SenderDeviceID: senderProof.Approval.WriterDevice, SenderGrantID: senderGrantID,
		RecipientID: recipientRoster.profileID, RecipientDeviceID: recipientProof.Approval.WriterDevice, RecipientGrantID: recipientGrantID,
		Revision: 1, ExpiresAtMS: now.Add(2 * time.Minute).UnixMilli(),
	}
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: scope, maxRows: 32}
	genesis := testRelayAuthorityGenesis(t, fixture, authority)
	type rosterEntry struct {
		roster verifiedRelayRoster
		proof  relayRosterProof
		grant  string
	}
	entries := []rosterEntry{{senderRoster, senderProof, senderGrantID}, {recipientRoster, recipientProof, recipientGrantID}}
	if friendRequest {
		entries = append(entries, rosterEntry{foreignRoster, foreignProof, foreignGrantID})
	}
	mutation := func(ctx context.Context, tx *sql.Tx) error {
		if qualifiedStandby {
			if err := ensureRelayStandbyCapabilitySchema(ctx, tx); err != nil {
				return err
			}
		}
		for _, entry := range entries {
			policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
			if err := relaypolicy.IssueGrant(ctx, tx, now, policy, relaypolicy.GrantRequest{
				ID: entry.grant, ProfileID: entry.roster.profileID, Source: relaypolicy.OperatorGrant, ExpiresAt: now.Add(time.Hour),
			}); err != nil {
				return err
			}
			result, err := observeRelayRoster(ctx, tx, scope, entry.roster.profileID, now, 15*time.Minute, 4, entry.proof,
				func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
					return nil
				})
			if err != nil {
				return err
			}
			if result != relayRosterAccepted {
				return errRelayRosterDenied
			}
		}
		if friendRequest || historyFanout {
			return nil
		}
		if err := storeRelayDirectRoute(ctx, tx, scope, now, 0, route); err != nil || electron == "" {
			return err
		}
		reverse := route
		reverse.SenderID, reverse.RecipientID = route.RecipientID, route.SenderID
		reverse.SenderDeviceID, reverse.RecipientDeviceID = route.RecipientDeviceID, route.SenderDeviceID
		reverse.SenderGrantID, reverse.RecipientGrantID = route.RecipientGrantID, route.SenderGrantID
		return storeRelayDirectRoute(ctx, tx, scope, now, 0, reverse)
	}
	head, err := authority.plan(ctx, genesis, strings.Repeat("b", 64), mutation)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.commitPrepared(ctx, genesis, head, mutation); err != nil {
		t.Fatal(err)
	}
	senderScopes, recipientScopes := relayDirectSend, relayDirectReceive
	if electron != "" {
		senderScopes, recipientScopes = relayDirectSend|relayDirectReceive, relayDirectSend|relayDirectReceive
	}
	if friendRequest {
		senderScopes, recipientScopes = relayRequestSubmit|relayRequestReceive, relayRequestReceive
	}
	if bilateralConsent {
		senderScopes |= relayDirectConsentSessionScopes
		recipientScopes |= relayDirectConsentSessionScopes
	}
	if fanoutCollectSibling {
		recipientScopes |= relayRequestReceive
	}
	rosterAuthority := relayRosterSessionAuthority(func(_ context.Context, _ membershipIdentityQuery,
		askedScope relaypolicy.FriendCodeScope, claim relaySessionClaim, _ relayRequestScope, at time.Time) (relayRosterSessionWindow, error) {
		window := relayRosterSessionWindow{Scope: askedScope, Head: claim.RosterHead, ExpiresMS: at.Add(2 * time.Minute).UnixMilli()}
		switch claim.ProfileID {
		case senderRoster.profileID:
			window.GrantID, window.Allowed = senderGrantID, senderScopes
		case recipientRoster.profileID:
			window.GrantID, window.Allowed = recipientGrantID, recipientScopes
		case foreignRoster.profileID:
			window.GrantID, window.Allowed = foreignGrantID, relayRequestReceive
		default:
			return relayRosterSessionWindow{}, errRelayRosterDenied
		}
		return window, nil
	})
	fixture.limits.ChallengeTTL = 10 * time.Second
	if electron != "" || friendRequest {
		// Code changes use separate signed sessions. The clean request fixture
		// also opens direct sessions after request traffic has finished.
		fixture.limits.MaxActive = 16
	}
	if revokeConsent || historyDirect {
		// Revocation recovery and the separate history workers use additional
		// authenticated sessions before their original server TTL elapses.
		fixture.limits.MaxActive = 32
	}
	if nativeHistoryMode == "interactive-sibling" {
		// The same test process opens the interactive history workers and then
		// separately bootstraps the sibling. Match the temporary production
		// Relay's active-session budget and session lifetime.
		fixture.limits.MaxActive = 64
		fixture.limits.SessionTTL = 30 * time.Second
	}
	runtime, err := newRelaySessionRuntime(fixture.store, scope, fixture.limits, clock, rosterAuthority)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.stop()
	_, _, secret, _ := relayHostObservationFixture()
	var prepared relayHostAuthorityHead
	var transitions []string
	failureStep := 0
	switch failFinal {
	case "issue":
		failureStep = 11
	case "claim":
		failureStep = 15
	}
	gate := &relayAuthorityGate{authority: authority, runtime: runtime, project: "pawtalk-012345abcdef",
		secret: secret, clock: clock, observe: func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			if request.Head != head {
				return relayHostObservationResponse{}, errors.New("unexpected sealed mailbox authority")
			}
			return validRelayHostTestResponse(t, secret, request), nil
		},
	}
	if friendRequest || historyFanout {
		gate.transition = func(_ context.Context, request relayHostTransitionRequest) (relayHostObservationResponse, error) {
			if request.Predecessor != head {
				return relayHostObservationResponse{}, errors.New("test Manager received a stale checkpoint")
			}
			switch request.Action {
			case relayHostPrepare:
				if prepared != (relayHostAuthorityHead{}) {
					return relayHostObservationResponse{}, errors.New("test Manager already has a prepared checkpoint")
				}
				prepared = request.Successor
			case relayHostFinalize:
				if request.Successor != prepared {
					return relayHostObservationResponse{}, errors.New("test Manager received an unprepared checkpoint")
				}
				if len(transitions) == failureStep {
					return relayHostObservationResponse{}, errors.New("test Manager cannot finalize the final operation")
				}
				head = prepared
				prepared = relayHostAuthorityHead{}
			default:
				return relayHostObservationResponse{}, errors.New("unexpected host transition")
			}
			transitions = append(transitions, request.Action)
			mac, err := request.mac(secret, relayHostTransitionResponseDomain)
			return relayHostObservationResponse{MAC: hex.EncodeToString(mac)}, err
		}
	}
	broker := &relayFriendRequestTestBroker{}
	var interactiveSiblingConsent relayFanoutConsent
	var interactiveSiblingTransitionOffset int
	mailbox := relayDeviceMailbox{gate: gate, broker: broker, maxTTL: time.Minute,
		limits:    relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 2},
		authorize: authorizeStoredRelayDirectRoute,
	}
	var nativeBroker relaySignalQualificationBroker
	if electron != "" {
		if !embeddedLive {
			nativeBroker = newRelaySignalQualificationBroker(t, ctx)
			mailbox.broker = nativeBroker
		}
		mailbox.limits = relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 8192, MaxReservedBytes: 32768, MaxReservations: 8}
		if historyInteractive {
			// Five authored events and five reverse receipts remain reserved
			// while the fixture broker intentionally retains all packets.
			mailbox.limits.MaxReservations = 12
			if ownBootstrap {
				// The retained mailbox carries the first two-device exchange and,
				// in the three-client scenario, two original A→B2 roots and their
				// independent B2→A device receipts.
				mailbox.limits.MaxReservations = 16
				if nativeHistoryMode == "interactive-sibling" {
					mailbox.limits.MaxReservations = 20
					// The combined scenario retains earlier settled IDs for exact retry.
					// Keep the live queue bounded at 20 while allowing tombstones
					// through both independently authorized category transfers.
					mailbox.limits.MaxRetainedReservations = 64
				}
				mailbox.limits.MaxReservedBytes = 64 * 1024
			}
		}
		if os.Getenv("PAWTALK_QUALIFY_TEXT_MUTATION") == "1" {
			// The fixture retains both original copies, two authored changes,
			// and the receipt for each addressed copy.
			mailbox.limits.MaxReservations = 12
		}
		if os.Getenv("PAWTALK_QUALIFY_SHARED_PINS") == "1" {
			// Two original copies, two shared pins, one reverse unpin and their receipts.
			mailbox.limits.MaxReservations = 10
		}
	}
	if friendRequest {
		mailbox.signalPreKeys = &relaySignalPreKeyPolicy{maxTotal: 8, maxPerDevice: 4}
		mailbox.friendRequests = &relayFriendRequestPolicy{
			limits: mailbox.limits, maxTTL: time.Minute, resolutions: electron != "",
			issuance: &relaypolicy.FriendCodeLimits{MaxStoredCodes: 8, MaxUsesPerCode: 1, MaxLifetime: 7 * 24 * time.Hour},
		}
		broker.beforePut = func() error {
			if len(transitions) != 8+interactiveSiblingTransitionOffset || transitions[len(transitions)-1] != relayHostFinalize {
				return errors.New("request reached broker before Manager finalize")
			}
			var uses, reservations int
			err := fixture.store.db.QueryRowContext(ctx, `SELECT
				(SELECT count(*) FROM relay_friend_code_uses),
				(SELECT count(*) FROM relay_friend_request_reservations)`).Scan(&uses, &reservations)
			if err != nil || uses != 1 || reservations != 1 {
				return errors.New("request reached broker before reservation commit")
			}
			return nil
		}
	}
	if bilateralConsent {
		mailbox.directConsent = &relayDirectConsentHTTPPolicy{maxOffers: 2, limits: relayDirectConsentLimits{
			maxPairs: 2, challengeTTL: 15 * time.Second, maxLease: time.Minute, policy: strings.Repeat("a", 64),
		}}
		if os.Getenv("PAWTALK_QUALIFY_PEER_CLOSURE") == "1" {
			mailbox.closureControlCapacity = 8
		}
		if candidateRelay != nil {
			mailbox.directConsent.limits.maxLease = 42 * time.Second
		}
		if qualifiedStandby {
			mailbox.directConsent.standbyCapability = true
			mailbox.directConsent.signalIdentity = true
		}
	}
	if nativeHistoryMode == "interactive-sibling" {
		t.Cleanup(func() {
			var all, ack, released, physical int
			err := fixture.store.db.QueryRowContext(context.Background(), `SELECT
				(SELECT count(*) FROM relay_device_mailbox),
				(SELECT count(*) FROM relay_device_mailbox_ack),
				(SELECT count(*) FROM relay_device_mailbox_released),
				(SELECT count(*) FROM relay_device_mailbox_broker_slots)`).Scan(&all, &ack, &released, &physical)
			t.Logf("DM03 primary mailbox retained=%d ack=%d released=%d physical=%d/%d liveLimit=%d err=%v",
				all, ack, released, physical, mailbox.limits.DeviceBrokerBudget.MaxRecords,
				mailbox.limits.MaxReservations, err)
		})
		mailbox.directConsent.limits.maxLease = 3 * time.Minute
		publisher := relayDirectConsentPublisher{gate: gate, limits: mailbox.directConsent.limits}
		a := (relayFanoutRoster{sender, senderProof, senderGrantID}).participant(t, sender.device)
		b2 := (relayFanoutRoster{recipient, recipientProof, recipientGrantID}).participant(t, sibling)
		interactiveSiblingConsent = seedRelayFanoutConsent(t, ctx, publisher, a, b2, 1)
		interactiveSiblingTransitionOffset = len(transitions)
	}
	initialTransitions := len(transitions)
	if embeddedLive {
		nativeBroker = prepareNativeCombinedFirstContactBroker(t, ctx, &mailbox)
		if nativeHistoryMode == "interactive-sibling" {
			// Production reconciles acknowledged ciphertext in the background.
			// Exercise that same sweep so settled fixture packets free live quota.
			t.Cleanup(startStandaloneRelayMaintenance(ctx,
				relayDeviceMailbox{gate: mailbox.gate, broker: mailbox.broker}, 100*time.Millisecond))
		}
		initialTransitions = len(transitions)
		if initialTransitions != 2+interactiveSiblingTransitionOffset || prepared != (relayHostAuthorityHead{}) {
			t.Fatalf("native fixture did not finalize the combined broker budget before HTTPS startup: transitions=%d offset=%d prepared=%+v", initialTransitions, interactiveSiblingTransitionOffset, prepared)
		}
	}
	if ownBootstrap {
		if !friendRequest || !embeddedLive || electron == "" {
			t.Fatal("own-device bootstrap requires native first contact and embedded Relay")
		}
		runtime.ownDeviceSync = true
		permissionExpiry := now.Add(2 * time.Minute)
		if nativeHistoryMode == "interactive-sibling" {
			permissionExpiry = now.Add(4 * time.Minute)
		}
		forward := relayOwnDevicePermission{ProfileID: recipientRoster.profileID,
			SenderDevice:    recipientProof.Approval.WriterDevice,
			RecipientDevice: publicKeyID(sibling.Public().(ed25519.PublicKey)),
			RosterHead:      recipientRoster.head, GrantID: recipientGrantID,
			Revision: 1, ExpiresMS: permissionExpiry.UnixMilli()}
		reverse := forward
		reverse.SenderDevice, reverse.RecipientDevice = forward.RecipientDevice, forward.SenderDevice
		for index, permission := range []relayOwnDevicePermission{forward, reverse} {
			if _, err := gate.change(ctx, strings.Repeat(string(rune('d'+index)), 64), func(ctx context.Context, tx *sql.Tx) error {
				return storeRelayOwnDevicePermission(ctx, tx, scope, now, 0, permission)
			}); err != nil {
				t.Fatalf("own-device permission %d: %v", index, err)
			}
		}
		initialTransitions = len(transitions)
	}
	if nativeHistoryMode == "interactive-sibling" {
		// The first-contact exchange completes before the separate room is
		// enrolled. Keep A's candidate route valid for both phases.
		mailbox.directConsent.limits.maxLease = 3 * time.Minute
	}
	if historyRecovery {
		mailbox.friendRequests.maxTTL = 15 * time.Second
		mailbox.directConsent.limits.maxLease = 2 * time.Minute
	}
	if historyFiles {
		if newNativeRelayAttachmentMailbox == nil {
			t.Fatal("native Windows attachment lease fixture is unavailable")
		}
		mailbox.attachments = newNativeRelayAttachmentMailbox(t, gate)
		if recoverAfterExpiry {
			// Keep the one-object quota. Exercise the production attachment
			// sweep before the renewed upload rather than increasing fixture limits.
			defer startStandaloneRelayMaintenance(ctx, relayDeviceMailbox{attachments: mailbox.attachments}, time.Second)()
		}
	}
	if historyFanout {
		mailbox.directConsent.limits.maxLease = 2 * time.Minute
		if fanoutCollectSibling {
			mailbox.directConsent.sibling = &relaySiblingConsentHTTPPolicy{maxCollections: 2, collectionTTL: 20 * time.Second}
		}
		runRelayFriendsFanoutFixture(t, ctx, electron, fixture, mailbox, nativeBroker,
			relayFanoutRoster{sender, senderProof, senderGrantID},
			relayFanoutRoster{recipient, recipientProof, recipientGrantID}, sibling, fanoutCollectSibling, fanoutRecoverReceipt, fanoutInteractive,
			fanoutAlternate, fanoutAlternateRetained, fanoutReadReceipts)
		return
	}
	certificate, _, err := roomCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(certificate.Certificate[0])
	fingerprint := hex.EncodeToString(pin[:])
	maxInFlight := 2
	if historyFiles {
		maxInFlight = 8
	}
	if nativeHistoryMode == "interactive-sibling" {
		// Interactive receipts can still be in flight while both exact own
		// devices bootstrap; the fixture must not manufacture HTTP overload.
		maxInFlight = 8
	}
	handler := newRelayMailboxHTTPHandler(mailbox, maxInFlight)
	if typingNative {
		stock := handler.(*relayMailboxHTTPHandler)
		if attachQualifiedRelayTypingHTTP(stock, relayCapacitySnapshot{
			typingEnabled: true, maxTypingWaiters: 2, maxTypingConnections: 3,
		}, maxInFlight) == nil || stock.typing != nil || cap(stock.slots) != maxInFlight {
			t.Fatal("oversized Host typing budget changed the ordinary mailbox budget")
		}
		budget := relayCapacitySnapshot{typingEnabled: true, maxTypingWaiters: 1, maxTypingConnections: 2}
		if attachQualifiedRelayTypingHTTP(stock, budget, maxInFlight) != nil ||
			cap(stock.slots)+cap(stock.typing.(*relayTypingHTTPHandler).waitSlots) != maxInFlight {
			t.Fatal("qualified Go typing fixture did not mount")
		}
	}
	var lostFirstContact *relayFirstContactLostReply
	if friendRequest && electron != "" {
		lostFirstContact = &relayFirstContactLostReply{next: handler, bilateralConsent: bilateralConsent, revokeConsent: revokeConsent,
			selectionRevocation: revocationMode == "selection", historyDirect: historyDirect, historyRecovery: historyRecovery,
			standbyOutage: candidateRelay != nil, historyFiles: historyFiles, recoverAfterExpiry: recoverAfterExpiry, historyInteractive: historyInteractive,
			interactiveSibling: nativeHistoryMode == "interactive-sibling",
			sessionRuntime:     runtime,
			historyProfile:     historyProfile, directory: directory}
		lostFirstContact.retryResolution = embeddedLive
		handler = lostFirstContact
	}
	testServer := httptest.NewUnstartedServer(handler)
	testServer.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, SessionTicketsDisabled: true}
	testServer.StartTLS()
	defer testServer.Close()

	device := func(roster verifiedRelayRoster, key ed25519.PrivateKey, scopes relayRequestScope) relayMailboxHTTPClientDevice {
		t.Helper()
		encodedKey, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return relayMailboxHTTPClientDevice{
			DeviceKey: encodedKey,
			Expected: relaySessionClientExpectation{
				RelayID: scope.RelayID, GenerationID: scope.GenerationID, ProfileID: roster.profileID,
				DeviceID: publicKeyID(key.Public().(ed25519.PublicKey)), RosterHead: roster.head, Scopes: scopes,
				Fingerprint: fingerprint,
			},
		}
	}
	const envelopeID = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	expires := time.Now().Add(45 * time.Second).Truncate(time.Millisecond)
	if lostFirstContact != nil {
		senderRootKey, err := x509.MarshalPKCS8PrivateKey(sender.root)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(senderRootKey)
		recipientRootKey, err := x509.MarshalPKCS8PrivateKey(recipient.root)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(recipientRootKey)
		var ownSibling, ownSiblingAuthority, ownTemporaryRoom any
		if ownBootstrap {
			ownSibling = device(recipientRoster, sibling, recipientScopes)
			ownSiblingAuthority = relayFriendCodeClientAuthority{
				GrantID: recipientGrantID, GrantExpiresAtMS: now.Add(time.Hour).UnixMilli(), Roster: recipientProof, RootKey: recipientRootKey,
			}
			ownTemporaryRoom = prepareFirstContactOwnTemporaryRoom(t, ctx, recipient.device, sibling, sender.device,
				recipientProof, senderProof)
		}
		runRelayFirstContactElectronNativeHTTPS(t, ctx, electron, nativeBroker, lostFirstContact, map[string]any{
			"origin": testServer.URL, "certPem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})),
			"sender": device(senderRoster, sender.device, senderScopes), "recipient": device(recipientRoster, recipient.device, recipientScopes),
			"sibling":          ownSibling,
			"peerSiblingConsent": interactiveSiblingConsent,
			"temporaryOwnRoom": ownTemporaryRoom,
			"senderAuthority": relayFriendCodeClientAuthority{
				GrantID: senderGrantID, GrantExpiresAtMS: now.Add(time.Hour).UnixMilli(), Roster: senderProof, RootKey: senderRootKey,
			},
			"recipientAuthority": relayFriendCodeClientAuthority{
				GrantID: recipientGrantID, GrantExpiresAtMS: now.Add(time.Hour).UnixMilli(), Roster: recipientProof, RootKey: recipientRootKey,
			},
			"siblingAuthority": ownSiblingAuthority,
			"expiresAtMs":      expires.UnixMilli(), "requestTTLMillis": mailbox.friendRequests.maxTTL.Milliseconds(),
			"bilateralConsent":    bilateralConsent,
			"revokeConsent":       revokeConsent,
			"selectionRevocation": revocationMode == "selection",
			"historyDirect":       historyDirect,
			"historyRecovery":     historyRecovery,
			"historyFiles":        historyFiles,
			"recoverAfterExpiry":  recoverAfterExpiry,
			"historyInteractive":  historyInteractive,
			"historyProfile":      historyProfile,
			"candidateRelay":      candidateRelay,
			"retryResolution":     embeddedLive,
			"clockAdvanceMs":      clockAdvance.Milliseconds(),
		})
		wantTransitions, wantRoutes := 10, 0
		if bilateralConsent {
			wantTransitions, wantRoutes = 16, 2
		}
		if nativeHistoryMode == "interactive-sibling" {
			wantRoutes += 2 // The additional exact A↔B2 direct consent is Host-sealed before startup.
		}
		wantRevoked := 0
		if revokeConsent {
			wantTransitions, wantRevoked = 18, 2
		}
		if ownBootstrap {
			// Sibling identity/prekey publication and bilateral bootstrap cross
			// the same Host authority gate as the first-contact operations.
			wantTransitions += 4
		}
		if len(transitions)-initialTransitions != wantTransitions || runtime.authorityUncertain {
			t.Fatalf("first-contact native retry unexpectedly advanced Host: transitions=%d, initial=%d, expected delta=%d, uncertain=%t",
				len(transitions), initialTransitions, wantTransitions, runtime.authorityUncertain)
		}
		var uses, reservations, addresses, preKeys, claims, settled, acceptedResponses, directRoutes, revokedRoutes int
		err = fixture.store.db.QueryRowContext(ctx, `SELECT
			(SELECT count(*) FROM relay_friend_code_uses),
			(SELECT count(*) FROM relay_friend_request_reservations),
			(SELECT count(*) FROM relay_friend_request_addresses),
			(SELECT count(*) FROM relay_signal_prekey_publications WHERE profile_id=? AND device_id=? AND grant_id=?),
			(SELECT count(*) FROM relay_signal_prekey_claims),
			(SELECT count(*) FROM relay_friend_request_settlements WHERE acknowledged=1),
			(SELECT count(*) FROM relay_friend_resolutions WHERE acknowledged=1 AND broker_sequence>0),
			(SELECT count(*) FROM relay_direct_route_permissions),
			(SELECT count(*) FROM relay_direct_route_permissions WHERE revoked=1 AND revision=2)`,
			recipientRoster.profileID, recipientProof.Approval.WriterDevice, recipientGrantID).
			Scan(&uses, &reservations, &addresses, &preKeys, &claims, &settled, &acceptedResponses, &directRoutes, &revokedRoutes)
		wantPreKeys := 1
		if ownBootstrap {
			wantPreKeys++
		}
		if err != nil || uses != 1 || reservations != 1 || addresses != 1 || preKeys != wantPreKeys || claims != 1 || settled != 1 ||
			acceptedResponses != 1 || directRoutes != wantRoutes || revokedRoutes != wantRevoked {
			t.Fatalf("first-contact restart left unexpected Relay journals: uses=%d reservations=%d addresses=%d prekeys=%d claims=%d settled=%d responses=%d direct routes=%d revoked=%d, %v",
				uses, reservations, addresses, preKeys, claims, settled, acceptedResponses, directRoutes, revokedRoutes, err)
		}
		if os.Getenv("PAWTALK_QUALIFY_PEER_CLOSURE") == "1" {
			var tickets, acknowledged int
			if err := fixture.store.db.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(acknowledged),0) FROM main.relay_closure_control`).Scan(&tickets, &acknowledged); err != nil || tickets != 1 || acknowledged != 1 {
				t.Fatalf("expected one immutable authenticated post-block control ticket: tickets=%d acknowledged=%d err=%v", tickets, acknowledged, err)
			}
		}
		if qualifiedStandby {
			var signed int
			err := fixture.store.db.QueryRowContext(ctx, `SELECT count(*) FROM relay_standby_capabilities
				WHERE relay_id=? AND generation_id=? AND feature=?`, scope.RelayID, scope.GenerationID, relayStandbyProposalCapability).Scan(&signed)
			if err != nil || signed != 2 {
				t.Fatalf("A has %d signed proposal device proofs: %v", signed, err)
			}
		}
		return
	}
	if electron != "" {
		if typingNative {
			runRelayTypingElectronNativeHTTPS(t, ctx, electron, map[string]any{
				"origin":    testServer.URL,
				"certPem":   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})),
				"sender":    device(senderRoster, sender.device, senderScopes),
				"recipient": device(recipientRoster, recipient.device, recipientScopes),
			})
			return
		}
		runRelaySignalElectronNativeHTTPS(t, ctx, electron, nativeBroker, map[string]any{
			"origin": testServer.URL, "certPem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})),
			"sender": device(senderRoster, sender.device, senderScopes), "recipient": device(recipientRoster, recipient.device, recipientScopes),
			"sibling": device(recipientRoster, sibling, recipientScopes), "envelopeId": envelopeID, "expiresAtMs": expires.UnixMilli(),
			"senderRoot":    b64.EncodeToString(sender.root.Public().(ed25519.PublicKey)),
			"recipientRoot": b64.EncodeToString(recipient.root.Public().(ed25519.PublicKey)),
		})
		return
	}
	ciphertext := []byte("synthetic opaque mailbox packet\x00\xff")
	var foreignDevice *relayMailboxHTTPClientDevice
	var codeAuthority *relayFriendCodeClientAuthority
	var targetSenderAuthority *relayFriendCodeClientAuthority
	if friendRequest {
		x := device(foreignRoster, foreign.device, relayRequestReceive)
		foreignDevice = &x
		codeAuthority = &relayFriendCodeClientAuthority{
			GrantID: recipientGrantID, GrantExpiresAtMS: now.Add(time.Hour).UnixMilli(), Roster: recipientProof,
		}
		targetSenderAuthority = &relayFriendCodeClientAuthority{
			GrantID: senderGrantID, GrantExpiresAtMS: now.Add(time.Hour).UnixMilli(), Roster: senderProof,
		}
		if failFinal == "" {
			// This isolated profile signs a real routed contact card in Node.
			codeAuthority.Directory = t.TempDir()
			codeAuthority.RootKey, err = x509.MarshalPKCS8PrivateKey(recipient.root)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	input, err := json.Marshal(struct {
		Foreign                     *relayMailboxHTTPClientDevice   `json:"foreign,omitempty"`
		FriendCodeAuthority         *relayFriendCodeClientAuthority `json:"friendCodeAuthority,omitempty"`
		FriendTargetSenderAuthority *relayFriendCodeClientAuthority `json:"friendTargetSenderAuthority,omitempty"`
		FailClaim                   bool                            `json:"failClaim,omitempty"`
		FinishClean                 bool                            `json:"finishClean,omitempty"`
		Origin                      string                          `json:"origin"`
		CertPEM                     string                          `json:"certPem"`
		Sender                      relayMailboxHTTPClientDevice    `json:"sender"`
		Recipient                   relayMailboxHTTPClientDevice    `json:"recipient"`
		Sibling                     relayMailboxHTTPClientDevice    `json:"sibling"`
		EnvelopeID                  string                          `json:"envelopeId"`
		ExpiresAtMS                 int64                           `json:"expiresAtMs"`
		Ciphertext                  []byte                          `json:"ciphertext"`
	}{
		Origin: testServer.URL, CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})),
		Foreign: foreignDevice, FriendCodeAuthority: codeAuthority, FriendTargetSenderAuthority: targetSenderAuthority,
		FailClaim: failFinal == "claim", FinishClean: failFinal == "",
		Sender: device(senderRoster, sender.device, senderScopes), Recipient: device(recipientRoster, recipient.device, recipientScopes),
		Sibling: device(recipientRoster, sibling, recipientScopes), EnvelopeID: envelopeID,
		ExpiresAtMS: expires.UnixMilli(), Ciphertext: ciphertext,
	})
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, node, filepath.Join("..", "client", "windows", "tests", "dm-relay-mailbox-http-client.cjs"))
	hideWindow(command)
	command.Stdin = bytes.NewReader(input)
	output, err := command.CombinedOutput()
	testServer.Close()
	if err != nil {
		t.Fatalf("Node mailbox HTTPS integration: %v\n%s", err, output)
	}
	if broker.record == nil || broker.record.Sequence != 41 || !bytes.Equal(broker.bytes, ciphertext) ||
		!broker.record.ExpiresAt.Equal(expires) {
		t.Fatalf("unexpected broker publication: record=%t", broker.record != nil)
	}
	if friendRequest {
		// Clean flow exercises the withdrawn reply and the own-invites
		// journal, including revocation of each issue by its exact ID.
		wantPairs := 8
		if failureStep != 0 {
			wantPairs = failureStep / 2
		}
		want := make([]string, 0, 2*wantPairs+1)
		for range wantPairs {
			want = append(want, relayHostPrepare, relayHostFinalize)
		}
		if failureStep != 0 {
			want = append(want, relayHostPrepare)
		}
		if !slices.Equal(transitions, want) || runtime.authorityUncertain != (failureStep != 0) ||
			(failureStep != 0 && prepared.Revision != head.Revision+1) {
			t.Fatalf("unexpected checkpoint transitions: %v, uncertain=%t", transitions, runtime.authorityUncertain)
		}
		var codes, revoked, uses, reserved, published, direct, preKeys, claims, addresses, acknowledged int
		err := fixture.store.db.QueryRowContext(ctx, `SELECT
			(SELECT count(*) FROM relay_friend_codes),
			(SELECT count(*) FROM relay_friend_codes WHERE revoked_at_ms IS NOT NULL),
			(SELECT count(*) FROM relay_friend_code_uses),
			(SELECT count(*) FROM relay_friend_request_reservations),
			(SELECT count(*) FROM relay_friend_request_publications),
			(SELECT count(*) FROM relay_device_mailbox),
			(SELECT count(*) FROM relay_signal_prekey_publications WHERE grant_id=? AND device_id=? AND ec_prekey_id=2 AND pq_prekey_id=3),
			(SELECT count(*) FROM relay_signal_prekey_claims WHERE requester_grant_id=? AND request_id=? AND ec_prekey_id=2),
			(SELECT count(*) FROM relay_friend_request_addresses WHERE requester_grant_id=? AND recipient_device_id=?),
			(SELECT count(*) FROM relay_friend_request_settlements WHERE acknowledged=1 AND released=0)`,
			recipientGrantID, recipientProof.Approval.WriterDevice, senderGrantID, envelopeID,
			senderGrantID, recipientProof.Approval.WriterDevice).
			Scan(&codes, &revoked, &uses, &reserved, &published, &direct, &preKeys, &claims, &addresses, &acknowledged)
		wantCodes, wantRevoked := 2, 1
		if failureStep == 0 {
			wantCodes, wantRevoked = 3, 2
		}
		if err != nil || codes != wantCodes || revoked != wantRevoked || acknowledged != 1 || uses != 1 || reserved != 1 || published != 1 || direct != 0 || preKeys != 1 || claims != 1 || addresses != 1 || broker.gets != 1 {
			t.Fatalf("unexpected request state: codes=%d revoked=%d uses=%d reserved=%d published=%d direct=%d prekeys=%d claims=%d addresses=%d acknowledged=%d reads=%d err=%v",
				codes, revoked, uses, reserved, published, direct, preKeys, claims, addresses, acknowledged, broker.gets, err)
		}
		if failFinal == "claim" {
			var stored int
			err := fixture.store.db.QueryRowContext(ctx, `SELECT count(*) FROM relay_signal_prekey_claims
				WHERE requester_grant_id=? AND request_id=? AND ec_prekey_id=5`,
				senderGrantID, strings.Repeat("8", 64)).Scan(&stored)
			if err != nil || stored != 1 {
				t.Fatalf("failed FINALIZE did not retain the prepared claim: %d, %v", stored, err)
			}
		}
		if failureStep == 0 {
			var sweep relaypolicy.FriendRequestCleanupSweep
			if count, err := mailbox.reconcileFriendRequests(ctx, &sweep, 8); count != 1 || err != nil || broker.record != nil {
				t.Fatalf("host cleanup = %d, %v, payload present=%t", count, err, broker.record != nil)
			}
			if count, err := mailbox.reconcileFriendRequests(ctx, &sweep, 8); count != 0 || err != nil || broker.deletes != 1 {
				t.Fatalf("repeated cleanup = %d, %v, broker deletions=%d", count, err, broker.deletes)
			}
			var released int
			if err := fixture.store.db.QueryRowContext(ctx,
				"SELECT count(*) FROM relay_friend_request_settlements WHERE acknowledged=1 AND released=1").Scan(&released); err != nil || released != 1 {
				t.Fatalf("released queue charge = %d, %v", released, err)
			}
			testIssueConsentFromSettledContact(t, fixture, gate, mailbox.friendRequests.limits, envelopeID,
				relayDirectRoutePairParticipant{
					Device: relayDirectRoutePairDevice{route.SenderID, route.SenderDeviceID}, GrantID: senderGrantID, RosterHead: senderRoster.head,
				}, relayDirectRoutePairParticipant{
					Device: relayDirectRoutePairDevice{route.RecipientID, route.RecipientDeviceID}, GrantID: recipientGrantID, RosterHead: recipientRoster.head,
				})
		}
		for _, mutation := range []struct {
			queries         []string
			clearSettlement bool
		}{
			{queries: []string{"DELETE FROM relay_signal_prekey_claims"}},
			{queries: []string{"DELETE FROM relay_friend_request_sender_rosters"}},
			{queries: []string{"UPDATE relay_friend_request_addresses SET sender_signal_proof='{}'"}},
			{queries: []string{"DELETE FROM relay_friend_request_sender_rosters", "DELETE FROM relay_friend_request_addresses"}, clearSettlement: true},
		} {
			tx := fixture.tx(t)
			if mutation.clearSettlement {
				if _, err := tx.ExecContext(ctx, "DELETE FROM relay_friend_request_settlements"); err != nil {
					_ = tx.Rollback()
					t.Fatal(err)
				}
				if _, err := authority.current(ctx, tx); err != nil {
					_ = tx.Rollback()
					t.Fatalf("changing the payload settlement changed the authority head: %v", err)
				}
			}
			for _, query := range mutation.queries {
				if _, err := tx.ExecContext(ctx, query); err != nil {
					_ = tx.Rollback()
					t.Fatal(err)
				}
			}
			_, err := authority.current(ctx, tx)
			if rollbackErr := tx.Rollback(); rollbackErr != nil || !errors.Is(err, errRelayServerAuthorityMismatch) {
				t.Fatalf("changing finalized request metadata did not change verified authority: %v, %v", err, rollbackErr)
			}
		}
		if failureStep == 0 {
			senderScopes, recipientScopes = relayDirectConsentSessionScopes, relayDirectConsentSessionScopes
			testIssueConsentHTTPFromSettledContact(t, ctx, fixture, mailbox,
				relaypolicy.FriendRequestInboxKey{RequesterID: route.SenderID, RequestID: envelopeID},
				relayDirectRoutePairDevice{route.SenderID, route.SenderDeviceID},
				relayDirectRoutePairDevice{route.RecipientID, route.RecipientDeviceID})
		}
		return
	}
	// Pending discovery, Signal identity lookup and denied fetches may not read
	// ciphertext from the broker. Only the two successful explicit fetches do.
	if broker.gets != 2 {
		t.Fatalf("unexpected broker ciphertext reads: total=%d, want 2", broker.gets)
	}
	var (
		queued, settled int
		settledDigest   []byte
	)
	digest := sha256.Sum256(ciphertext)
	err = fixture.store.db.QueryRowContext(ctx, `
		SELECT (SELECT COUNT(*) FROM relay_device_mailbox), COUNT(*), MAX(m.ciphertext_digest)
		FROM relay_device_mailbox_ack a
		JOIN relay_device_mailbox m USING(relay_id, generation_id, sender_id, sender_device_id, envelope_id)`).
		Scan(&queued, &settled, &settledDigest)
	if err != nil || queued != 1 || settled != 1 || !bytes.Equal(settledDigest, digest[:]) {
		t.Fatalf("unexpected durable mailbox state: queued=%d, settled=%d, error=%v", queued, settled, err)
	}
}
