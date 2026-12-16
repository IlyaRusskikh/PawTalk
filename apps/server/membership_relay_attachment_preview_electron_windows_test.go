package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const previewFixtureMaxBody = 64 << 10
const previewFixtureMaxCiphertext = 40 << 10

type previewFixtureAttempt struct {
	request, reply [32]byte
	status         int
}

type previewFixtureObserver struct {
	next              http.Handler
	primary           bool
	metadataOK        string
	mu                sync.Mutex
	objects           map[string]string
	published         map[string]bool
	submissions       map[string][]previewFixtureAttempt
	counts            map[string]int
	denials           []string
	early             int
	droppedWithdrawal bool
}

func (observer *previewFixtureObserver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != relayMailboxHTTPPath || strings.Contains(r.Header.Get("Content-Type"), "octet-stream") {
		observer.next.ServeHTTP(w, r)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, previewFixtureMaxBody+1))
	if err != nil || len(body) > previewFixtureMaxBody {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	defer clear(body)
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	request, err := readRelayMailboxHTTPRequest(bytes.NewReader(body))
	if err != nil {
		observer.next.ServeHTTP(w, r)
		return
	}
	switch request.op {
	case "reserveAttachmentV2", "finishAttachmentUpload", "submitWithAttachments", "submit", "fetch", "fetchAttachmentReference", "fetchAttachment",
		"publishSignalIdentity", "publishFileGalleryCapability", "getFileGalleryCapability", "publishFilePreviewCapability",
		"getFilePreviewCapability", "lookupDirectConsent":
	default:
		observer.next.ServeHTTP(w, r)
		return
	}
	observer.mu.Lock()
	if request.op == "submitWithAttachments" && (len(request.attachmentIDs) != 1 || !observer.published[request.attachmentIDs[0]]) {
		observer.early++
	}
	if request.op == "fetchAttachment" || request.op == "submit" {
		if _, err := os.Stat(observer.metadataOK); err != nil {
			observer.early++
		}
	}
	dropWithdrawal := false
	if observer.primary && request.op == "publishFilePreviewCapability" && !observer.droppedWithdrawal {
		proof, err := parseRelayFilePreviewProof(request.preKeyProof)
		dropWithdrawal = err == nil && !*proof.Supported
	}
	drop := dropWithdrawal || observer.primary && request.op == "submitWithAttachments" && len(observer.submissions[request.envelopeID]) == 0
	observer.mu.Unlock()

	reply := &relayFirstContactFixtureResponse{ResponseWriter: w, drop: drop}
	observer.next.ServeHTTP(reply, r)
	observer.mu.Lock()
	if reply.discard && dropWithdrawal {
		observer.droppedWithdrawal = true
	}
	if reply.status == http.StatusOK {
		observer.counts[request.op]++
		switch request.op {
		case "reserveAttachmentV2":
			var reserved relayAttachmentV2HTTPReply
			if json.Unmarshal(reply.body.Bytes(), &reserved) != nil || !validHexID(reserved.ObjectID, 64) || !validHexID(request.digest, 64) {
				observer.early++
			} else {
				observer.objects[request.envelopeID] = request.digest
			}
		case "finishAttachmentUpload":
			observer.published[request.objectID] = true
		}
	} else if reply.status != 0 && len(observer.denials) < 16 {
		// Report only the operation and status. Payloads, credentials and proofs
		// remain outside CI logs when an installed native fixture fails.
		observer.denials = append(observer.denials, request.op+"="+http.StatusText(reply.status))
	}
	if request.op == "submitWithAttachments" {
		observer.submissions[request.envelopeID] = append(observer.submissions[request.envelopeID],
			previewFixtureAttempt{sha256.Sum256(body), sha256.Sum256(reply.body.Bytes()), reply.status})
	}
	observer.mu.Unlock()
	if reply.discard {
		panic(http.ErrAbortHandler)
	}
}

func openPreviewFixtureRelay(t *testing.T, ctx context.Context, scope relaypolicy.FriendCodeScope, now time.Time,
	left, right relayFanoutRoster, sibling ed25519.PrivateKey, primary bool, metadataOK string,
) (map[string]any, *previewFixtureObserver, relaySignalQualificationBroker) {
	t.Helper()
	fixture := newRelayRosterTestFixture(t, scope)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: scope, maxRows: 64}
	genesis := testRelayAuthorityGenesis(t, fixture, authority)
	grants := map[string]string{}
	mutate := func(ctx context.Context, tx *sql.Tx) error {
		if err := ensureRelayFileGalleryCapabilitySchema(ctx, tx, scope); err != nil {
			return err
		}
		if err := ensureRelayFilePreviewCapabilitySchema(ctx, tx, scope); err != nil {
			return err
		}
		for _, roster := range []relayFanoutRoster{left, right} {
			profile := verifiedTestRelayRoster(t, roster.proof).profileID
			grants[profile] = roster.grant
			if err := relaypolicy.IssueGrant(ctx, tx, now, testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4}),
				relaypolicy.GrantRequest{ID: roster.grant, ProfileID: profile, Source: relaypolicy.OperatorGrant, ExpiresAt: now.Add(time.Hour)}); err != nil {
				return err
			}
			result, err := observeRelayRoster(ctx, tx, scope, profile, now, 15*time.Minute, 4, roster.proof,
				func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
					return nil
				})
			if err != nil || result != relayRosterAccepted {
				return errRelayRosterDenied
			}
		}
		return nil
	}
	head, err := authority.plan(ctx, genesis, strings.Repeat("b", 64), mutate)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.commitPrepared(ctx, genesis, head, mutate); err != nil {
		t.Fatal(err)
	}
	fixture.limits.ChallengeTTL, fixture.limits.MaxActive = 10*time.Second, 32
	runtime, err := newRelaySessionRuntime(fixture.store, scope, fixture.limits, time.Now, relayRosterSessionAuthority(
		func(_ context.Context, _ membershipIdentityQuery, requested relaypolicy.FriendCodeScope,
			claim relaySessionClaim, _ relayRequestScope, at time.Time) (relayRosterSessionWindow, error) {
			grant := grants[claim.ProfileID]
			if requested != scope || grant == "" {
				return relayRosterSessionWindow{}, errRelayRosterDenied
			}
			return relayRosterSessionWindow{Scope: scope, Head: claim.RosterHead, GrantID: grant,
				Allowed: relayDirectConsentSessionScopes, ExpiresMS: at.Add(time.Minute).UnixMilli()}, nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runtime.stop)
	_, _, secret, _ := relayHostObservationFixture()
	host := standaloneConsentFixtureHost{t: t, secret: secret, confirmed: head}
	gate := &relayAuthorityGate{authority: authority, runtime: runtime, project: "pawtalk-abcdef012345",
		secret: secret, clock: time.Now, observe: host.observe, transition: host.transition}
	policy := &relayDirectConsentHTTPPolicy{maxOffers: 2, signalIdentity: true, fileGalleryCapability: true, filePreviewCapability: true,
		limits: relayDirectConsentLimits{maxPairs: 2, challengeTTL: 15 * time.Second, maxLease: 2 * time.Minute, policy: strings.Repeat("b", 64)}}
	authorize := authorizeConsentManagedRelayDirectRoute(policy.limits.policy)
	lease, _ := openManagedAttachmentTestLease(t, t.TempDir(), scope)
	reservationSlots := int64(4)
	if os.Getenv("PAWTALK_QUALIFY_PREVIEW_STOCK_WINDOWS") == "1" && !primary {
		reservationSlots++ // One additional stock Paw file after the native baseline.
	}
	attachments, err := newRelayAttachmentMailbox(gate, lease, authorize, relaypolicy.AttachmentLimits{MaxAttachmentBytes: 2 << 20,
		MaxReservedBytes: 8 << 20, MaxReservations: reservationSlots, MaxRetainedReservations: 8, MaxSenderReservedBytes: 8 << 20,
		MaxSenderReservations: reservationSlots, MaxSenderRetained: 8, MaxTTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	mailbox := relayDeviceMailbox{gate: gate, maxTTL: time.Minute, authorize: authorize, directConsent: policy, attachments: attachments,
		limits: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: previewFixtureMaxCiphertext, MaxReservedBytes: 1 << 20, MaxReservations: 16}}
	broker := prepareNativeCombinedFirstContactBroker(t, ctx, &mailbox)
	// Keep the evidence helper, but give the HTTP handler the real embedded
	// broker so its ordinary authenticated storage-class header is emitted.
	mailbox.broker = broker.(*relayNativeCombinedFirstContactBroker).embeddedRelayBroker
	publisher := relayDirectConsentPublisher{gate: gate, limits: policy.limits}
	sender, qualified, legacy := left.participant(t, left.signer.device), right.participant(t, right.signer.device), right.participant(t, sibling)
	confirmInFixture := os.Getenv("PAWTALK_QUALIFY_PREVIEW_STOCK_WINDOWS") != "1"
	consents := []relayFanoutConsent{seedRelayFanoutOffer(t, ctx, publisher, sender, qualified, 0, confirmInFixture),
		seedRelayFanoutOffer(t, ctx, publisher, sender, legacy, 1, confirmInFixture)}
	observer := &previewFixtureObserver{next: newRelayMailboxHTTPHandler(mailbox, 8), primary: primary, metadataOK: metadataOK,
		objects: map[string]string{}, published: map[string]bool{}, submissions: map[string][]previewFixtureAttempt{}, counts: map[string]int{}}
	server, cert := newRelayAttachmentHTTPTestServer(t, observer)
	pin := sha256.Sum256(cert.Certificate[0])
	device := func(participant relayDirectRoutePairParticipant, key ed25519.PrivateKey) relayMailboxHTTPClientDevice {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { clear(der) })
		return relayMailboxHTTPClientDevice{DeviceKey: der, Expected: relaySessionClientExpectation{RelayID: scope.RelayID,
			GenerationID: scope.GenerationID, Fingerprint: hex.EncodeToString(pin[:]), ProfileID: participant.Device.ProfileID,
			DeviceID: participant.Device.DeviceID, RosterHead: participant.RosterHead, Scopes: relayDirectConsentSessionScopes}}
	}
	return map[string]any{"origin": server.URL, "certPem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})),
		"sender": device(sender, left.signer.device), "qualified": device(qualified, right.signer.device), "legacy": device(legacy, sibling),
		"consents": consents, "grants": map[string]string{"sender": left.grant, "qualified": right.grant, "legacy": right.grant}}, observer, broker
}

type previewFixtureResult struct {
	Primary      []previewFixtureCopy `json:"primary"`
	Alternate    []previewFixtureCopy `json:"alternate"`
	StockWindows bool                 `json:"stockWindows"`
}

type previewFixtureCopy struct {
	EnvelopeID, SealedDigest, PacketDigest, ReceiptDigest string
	RecipientDeviceID                                     string
	Preview                                               bool
}

func TestRelayQualifiedAttachmentPreviewElectronNativeHTTPS(t *testing.T) {
	electron := nativeRelayElectron(t)
	ctx, cancel := context.WithTimeout(t.Context(), 125*time.Second)
	defer cancel()
	now := time.Now().Truncate(time.Millisecond)
	sender, recipient, sibling := newTestMemberSigner(61), newTestMemberSigner(62), newTestMemberSigner(63).device
	left := relayFanoutRoster{sender, signTestRelayRoster(t, sender.root, sender.device, verifiedRelayRoster{}, now), "preview-fixture-sender"}
	right := relayFanoutRoster{recipient, signTestRelayRoster(t, recipient.root, recipient.device, verifiedRelayRoster{}, now, sibling), "preview-fixture-recipient"}
	directory := t.TempDir()
	metadataOK := filepath.Join(directory, "protected-preview-checked")
	primary, observedA, brokerA := openPreviewFixtureRelay(t, ctx, relaypolicy.FriendCodeScope{RelayID: strings.Repeat("4", 64),
		GenerationID: strings.Repeat("5", 64)}, now, left, right, sibling, true, metadataOK)
	left.grant, right.grant = "preview-alternate-sender", "preview-alternate-recipient"
	alternate, observedB, brokerB := openPreviewFixtureRelay(t, ctx, relaypolicy.FriendCodeScope{RelayID: strings.Repeat("6", 64),
		GenerationID: strings.Repeat("7", 64)}, now, left, right, sibling, false, metadataOK)
	fixtureInput := map[string]any{"primary": primary, "alternate": alternate, "senderRoster": left.proof,
		"recipientRoster": right.proof, "directory": directory, "metadataOK": metadataOK}
	if os.Getenv("PAWTALK_QUALIFY_PREVIEW_STOCK_WINDOWS") == "1" {
		rootDER := func(key ed25519.PrivateKey) []byte {
			der, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { clear(der) })
			return der
		}
		fixtureInput["senderRootKey"] = rootDER(sender.root)
		fixtureInput["recipientRootKey"] = rootDER(recipient.root)
	}
	input, err := json.Marshal(fixtureInput)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(input)
	script, err := filepath.Abs(filepath.Join("..", "client", "windows", "tests", "dm-qualified-attachment-preview-relay-native.cjs"))
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, electron, script)
	command.Env = append(os.Environ(), "TEMP="+directory, "TMP="+directory)
	command.WaitDelay = 3 * time.Second
	hideWindow(command)
	command.Stdin = bytes.NewReader(input)
	var diagnostics bytes.Buffer
	command.Stderr = &diagnostics
	stdout, err := command.Output()
	if err != nil {
		observedA.mu.Lock()
		observedB.mu.Lock()
		t.Logf("Relay HTTP counts on failure: A=%v B=%v", observedA.counts, observedB.counts)
		t.Logf("Relay HTTP denials on failure: A=%v B=%v", observedA.denials, observedB.denials)
		observedB.mu.Unlock()
		observedA.mu.Unlock()
		t.Fatalf("qualified attachment preview failed: %v\n%s\n%s", err, stdout, diagnostics.String())
	}
	var result previewFixtureResult
	if err := json.Unmarshal(bytes.TrimSpace(stdout), &result); err != nil {
		t.Fatalf("invalid native attachment preview result: %v\n%s", err, stdout)
	}
	expectedAlternate := 4
	if result.StockWindows {
		expectedAlternate++
	}
	if len(result.Primary) != 4 || len(result.Alternate) != expectedAlternate {
		t.Fatalf("invalid native attachment preview result: expected 4 primary and %d alternate copies\n%s", expectedAlternate, stdout)
	}
	if os.Getenv("PAWTALK_QUALIFY_PREVIEW_STOCK_WINDOWS") == "1" && !result.StockWindows {
		t.Fatal("two ordinary Paw Main/preload/renderer windows did not show the pending qualified preview")
	}
	if result.StockWindows {
		t.Log("two ordinary Paw windows opened exact friend history; qualified recipient rendered the pending JPEG before the original-fetch barrier")
	}
	verifyPreviewFixtureRelay(t, ctx, observedA, brokerA, result.Primary, 12, 4, 0, false)
	stockSent := result.StockWindows
	alternatePackets, alternateDownloads, alternateAttempts := 8, 4, 4
	if stockSent {
		alternatePackets += 2 // Addressed attachment packet and authenticated device receipt.
		alternateDownloads += 1
		alternateAttempts += 1
	}
	verifyPreviewFixtureRelay(t, ctx, observedB, brokerB, result.Alternate,
		alternateAttempts, alternatePackets, alternateDownloads, stockSent)
	for i, old := range result.Primary {
		current := result.Alternate[i]
		if old.SealedDigest != current.SealedDigest || old.RecipientDeviceID != current.RecipientDeviceID ||
			old.EnvelopeID == current.EnvelopeID || old.PacketDigest == current.PacketDigest {
			t.Fatal("alternate Relay did not preserve the sealed original under a fresh independent reference and addressed packet")
		}
	}
	t.Log("Qualified preview: protected device publication and sealed source; local withdrawal survives a dropped reply; exact retries and later legacy file on A, four native receipts on B")
}

func verifyPreviewFixtureRelay(t *testing.T, ctx context.Context, observer *previewFixtureObserver, broker relaySignalQualificationBroker,
	copies []previewFixtureCopy, attempts, packets, downloads int, stockSent bool,
) {
	t.Helper()
	brokerPackets, err := broker.verifiedPackets(ctx)
	if err != nil || len(brokerPackets) != packets {
		t.Fatalf("persistent broker packet count %d want %d: %v", len(brokerPackets), packets, err)
	}
	observer.mu.Lock()
	defer observer.mu.Unlock()
	previewLookups := 8
	previewPublications := 2
	if observer.primary {
		previewLookups = 9
	} else if stockSent {
		previewLookups++
		previewPublications++
	}
	if observer.early != 0 || observer.droppedWithdrawal != observer.primary || len(observer.published) != len(copies) ||
		len(observer.submissions) != len(copies) ||
		observer.counts["submitWithAttachments"] != attempts || observer.counts["fetchAttachment"] != downloads ||
		observer.counts["getFileGalleryCapability"] != 2 || observer.counts["submit"] != downloads ||
		observer.counts["publishFilePreviewCapability"] != previewPublications || observer.counts["getFilePreviewCapability"] != previewLookups ||
		(!observer.primary && observer.counts["fetchAttachmentReference"] < 4) {
		t.Fatalf("unexpected fixture Relay order/counts: early=%d published=%d addressed=%d counts=%v",
			observer.early, len(observer.published), len(observer.submissions), observer.counts)
	}
	seen := make(map[string]bool, packets)
	for i, copy := range copies {
		tried := observer.submissions[copy.EnvelopeID]
		expectedTries := attempts / 4
		if stockSent && !observer.primary && i == len(copies)-1 {
			expectedTries = 1
		}
		if len(tried) != expectedTries || slices.ContainsFunc(tried, func(attempt previewFixtureAttempt) bool { return attempt != tried[0] }) ||
			!validHexID(copy.SealedDigest, 64) ||
			observer.objects[copy.EnvelopeID] != copy.SealedDigest || seen[copy.PacketDigest] || countRelayPacketDigest(brokerPackets, copy.PacketDigest) != 1 {
			t.Fatal("attachment copy or same-address retry differs from persistent Relay evidence")
		}
		seen[copy.PacketDigest] = true
		if !observer.primary {
			if seen[copy.ReceiptDigest] || countRelayPacketDigest(brokerPackets, copy.ReceiptDigest) != 1 {
				t.Fatal("native receipt is missing, unbound, or reused in persistent Relay evidence")
			}
			seen[copy.ReceiptDigest] = true
		}
	}
	t.Logf("Persistent HTTPS evidence: %d originals, %d accepted submissions, %d original downloads, %d broker packets", len(observer.published), attempts, downloads, packets)
}
