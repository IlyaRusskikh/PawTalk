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
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayFriendsFanoutElectronNativeHTTPS(t *testing.T) {
	testRelayMailboxClientHTTPSWithConsent(t, false, "", nativeRelayElectron(t), true, "", "fanout")
}

func TestRelayFriendsIndependentProcessesConsentNativeHTTPS(t *testing.T) {
	t.Setenv("PAWTALK_QUALIFY_INDEPENDENT_PROCESS_CONSENT", "1")
	testRelayMailboxClientHTTPSWithConsent(t, false, "", nativeRelayElectron(t), true, "", "fanout")
}

func TestRelayFriendsTextExpiryRetryElectronNativeHTTPS(t *testing.T) {
	t.Setenv("PAWTALK_QUALIFY_TEXT_RETRY", "1")
	testRelayMailboxClientHTTPSWithConsent(t, false, "", nativeRelayElectron(t), true, "", "fanout")
}

func TestRelayFriendsNotificationPolicyElectronNativeHTTPS(t *testing.T) {
	t.Setenv("PAWTALK_QUALIFY_FRIENDS_TOAST", "1")
	testRelayMailboxClientHTTPSWithConsent(t, false, "", nativeRelayElectron(t), true, "", "fanout")
}

func TestRelayFriendsTextMutationElectronNativeHTTPS(t *testing.T) {
	t.Setenv("PAWTALK_QUALIFY_TEXT_MUTATION", "1")
	testRelayMailboxClientHTTPSWithConsent(t, false, "", nativeRelayElectron(t), true, "", "fanout")
}

func TestRelayFriendsSharedPinsElectronNativeHTTPS(t *testing.T) {
	t.Setenv("PAWTALK_QUALIFY_SHARED_PINS", "1")
	testRelayMailboxClientHTTPSWithConsent(t, false, "", nativeRelayElectron(t), true, "", "fanout")
}

func TestRelayFriendsInteractiveFanoutElectronNativeHTTPS(t *testing.T) {
	testRelayMailboxClientHTTPSWithConsent(t, false, "", nativeRelayElectron(t), true, "", "fanout-interactive")
}

func TestRelayFriendsInteractiveMultiDeviceConflictElectronNativeHTTPS(t *testing.T) {
	t.Setenv("PAWTALK_QUALIFY_EAR05_MULTIDEVICE", "1")
	testRelayMailboxClientHTTPSWithConsent(t, false, "", nativeRelayElectron(t), true, "", "fanout-interactive")
}

func TestRelayFriendsReadReceiptsElectronNativeHTTPS(t *testing.T) {
	testRelayMailboxClientHTTPSWithConsent(t, false, "", nativeRelayElectron(t), true, "", "fanout-read-receipts")
}

func TestRelayFriendsFanoutCollectorElectronNativeHTTPS(t *testing.T) {
	testRelayMailboxClientHTTPSWithConsent(t, false, "", nativeRelayElectron(t), true, "", "fanout-collect")
}

func TestRelayFriendsFanoutRecoverReceiptElectronNativeHTTPS(t *testing.T) {
	testRelayMailboxClientHTTPSWithConsent(t, false, "", nativeRelayElectron(t), true, "", "fanout-recover-receipt")
}

func TestRelayFriendsAlternateElectronNativeHTTPS(t *testing.T) {
	electron := nativeRelayElectron(t)
	t.Run("signed-withdrawal", func(t *testing.T) {
		testRelayMailboxClientHTTPSWithConsent(t, false, "", electron, true, "", "fanout-alternate")
	})
	t.Run("retained-offline", func(t *testing.T) {
		testRelayMailboxClientHTTPSWithConsent(t, false, "", electron, true, "", "fanout-alternate-retained")
	})
}

type relayFanoutRoster struct {
	signer testMemberSigner
	proof  relayRosterProof
	grant  string
}

func (roster relayFanoutRoster) participant(t *testing.T, key ed25519.PrivateKey) relayDirectRoutePairParticipant {
	t.Helper()
	verified := verifiedTestRelayRoster(t, roster.proof)
	return relayDirectRoutePairParticipant{
		Device: relayDirectRoutePairDevice{
			ProfileID: verified.profileID,
			DeviceID:  publicKeyID(key.Public().(ed25519.PublicKey)),
		},
		GrantID: roster.grant, RosterHead: verified.head,
	}
}

type relayFanoutConsent struct {
	DeviceID  string `json:"deviceId"`
	RequestID string `json:"requestId"`
	Digest    string `json:"digest"`
}

// Production first contact is profile-scoped. Here the two otherwise valid
// device-specific offers are supplied by the fixture, then passed through the
// normal Host-sealed consent writer before the signed native TLS sessions run.
func seedRelayFanoutConsent(t *testing.T, ctx context.Context, publisher relayDirectConsentPublisher,
	sender, reader relayDirectRoutePairParticipant, index int,
) relayFanoutConsent {
	return seedRelayFanoutOffer(t, ctx, publisher, sender, reader, index, true)
}

func seedRelayFanoutOffer(t *testing.T, ctx context.Context, publisher relayDirectConsentPublisher,
	sender, reader relayDirectRoutePairParticipant, index int, confirm bool,
) relayFanoutConsent {
	t.Helper()
	now := publisher.gate.clock().Truncate(time.Millisecond)
	first, second := sender, reader
	if first.Device.ProfileID > second.Device.ProfileID {
		first, second = second, first
	}
	terms := relayDirectConsentTerms{
		route: relayVerifiedDirectRoutePairConsent{
			Scope: publisher.gate.authority.scope, First: first, Second: second,
			ExpiresAtMS: now.Add(90 * time.Second).UnixMilli(), PolicyExpiresAtMS: now.Add(90 * time.Second).UnixMilli(),
		},
		challenge: strings.Repeat(string("12"[index]), 64), challengeExpires: now.Add(10 * time.Second).UnixMilli(),
	}
	digest, err := terms.digest(publisher.limits.policy)
	if err != nil {
		t.Fatal(err)
	}
	key := relaypolicy.FriendRequestInboxKey{RequesterID: sender.Device.ProfileID, RequestID: strings.Repeat(string("34"[index]), 64)}
	if _, err := publisher.gate.change(ctx, strings.Repeat(string("56"[index]), 64), func(ctx context.Context, tx *sql.Tx) error {
		ok, err := storeRelayDirectConsentOffer(ctx, tx, key, terms, digest, 2, now)
		if err == nil && !ok {
			return errors.New("fanout fixture offer was not stored")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if confirm {
		for index, participant := range []relayDirectRoutePairParticipant{sender, reader} {
			committed, err := publisher.confirm(ctx, terms, participant.Device,
				func(context.Context, *sql.Tx) (relayDirectRoutePairParticipant, error) { return participant, nil })
			if err != nil || committed != (index == 1) {
				t.Fatalf("fanout fixture consent half %d: committed=%t, %v", index+1, committed, err)
			}
		}
	}
	return relayFanoutConsent{reader.Device.DeviceID, key.RequestID, digest}
}

func runRelayFriendsFanoutFixture(t *testing.T, ctx context.Context, electron string, fixture *relaySessionTestFixture,
	mailbox relayDeviceMailbox, broker relaySignalQualificationBroker, sender, recipient relayFanoutRoster, sibling ed25519.PrivateKey,
	collectSibling, recoverReceipt, interactive, alternate, alternateRetained, readReceipts bool,
) {
	t.Helper()
	publisher := relayDirectConsentPublisher{gate: mailbox.gate, limits: mailbox.directConsent.limits}
	sending := sender.participant(t, sender.signer.device)
	receiving := recipient.participant(t, recipient.signer.device)
	siblingDevice := recipient.participant(t, sibling)
	consents := []relayFanoutConsent{
		seedRelayFanoutConsent(t, ctx, publisher, sending, receiving, 0),
	}
	if !collectSibling {
		consents = append(consents, seedRelayFanoutConsent(t, ctx, publisher, sending, siblingDevice, 1))
	} else {
		policy := *mailbox.directConsent
		policy.signalIdentity = true
		policy.consentPreKey = true
		policy.consentReceipt = recoverReceipt
		mailbox.directConsent = &policy
		mailbox.signalPreKeys = &relaySignalPreKeyPolicy{maxTotal: 4, maxPerDevice: 2}
	}
	if readReceipts {
		policy := *mailbox.directConsent
		policy.signalIdentity = true
		policy.readReceiptCapability = true
		mailbox.directConsent = &policy
	}
	var alternateDeadline int64
	siblingRoster := recipient
	if alternate {
		mailbox.authorize = authorizeConsentManagedRelayDirectRoute(publisher.limits.policy)
		previous := verifiedTestRelayRoster(t, recipient.proof)
		var retainedDevices []ed25519.PrivateKey
		if alternateRetained {
			retainedDevices = append(retainedDevices, recipient.signer.device)
		}
		proof := signTestRelayRoster(t, recipient.signer.root, sibling, previous, fixture.now, retainedDevices...)
		siblingRoster.proof = proof
		siblingDevice = siblingRoster.participant(t, sibling)
		if _, err := publisher.gate.change(ctx, strings.Repeat("e", 64), func(ctx context.Context, tx *sql.Tx) error {
			old, err := loadRelayDirectConsentOfferByDigest(ctx, tx, fixture.scope, consents[0].Digest)
			if err != nil {
				return err
			}
			alternateDeadline = old.Terms.route.ExpiresAtMS
			decision, err := observeRelayRoster(ctx, tx, fixture.scope, receiving.Device.ProfileID, fixture.now, 15*time.Minute, 4, proof,
				func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
					return nil
				})
			if err == nil && decision != relayRosterAccepted {
				return errRelayRosterDenied
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	observed := &relayFirstContactLostReply{next: newRelayMailboxHTTPHandler(mailbox, 8), bilateralConsent: true, historyDirect: true}
	if recoverReceipt {
		observed.blockedReceipt = func(request relayMailboxHTTPRequest, digest string) bool {
			return digest != "" && request.recipientID == sending.Device.ProfileID &&
				request.recipientDeviceID == sending.Device.DeviceID && request.envelopeID == fanoutPhysicalEnvelopeID(
				"pawtalk-friends-sibling-bootstrap-envelope-v1\x00", digest+fixture.scope.GenerationID+
					sending.Device.ProfileID+sending.Device.DeviceID+siblingDevice.Device.ProfileID+siblingDevice.Device.DeviceID)
		}
	}
	certificate, _, err := roomCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(observed)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13,
		NextProtos: []string{"http/1.1"}, SessionTicketsDisabled: true}
	server.StartTLS()
	defer server.Close()
	fingerprint := sha256.Sum256(certificate.Certificate[0])
	device := func(address relayDirectRoutePairParticipant, key ed25519.PrivateKey) relayMailboxHTTPClientDevice {
		t.Helper()
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return relayMailboxHTTPClientDevice{DeviceKey: der, Expected: relaySessionClientExpectation{
			RelayID: fixture.scope.RelayID, GenerationID: fixture.scope.GenerationID,
			ProfileID: address.Device.ProfileID, DeviceID: address.Device.DeviceID, RosterHead: address.RosterHead,
			Scopes: relayDirectConsentSessionScopes, Fingerprint: hex.EncodeToString(fingerprint[:]),
		}}
	}
	authority := func(roster relayFanoutRoster) relayFriendCodeClientAuthority {
		t.Helper()
		der, err := x509.MarshalPKCS8PrivateKey(roster.signer.root)
		if err != nil {
			t.Fatal(err)
		}
		return relayFriendCodeClientAuthority{GrantID: roster.grant, GrantExpiresAtMS: fixture.now.Add(time.Hour).UnixMilli(),
			Roster: roster.proof, RootKey: der}
	}
	primaryAuthority, peerAuthority, siblingAuthority := authority(sender), authority(recipient), authority(siblingRoster)
	defer clear(siblingAuthority.RootKey)
	defer clear(primaryAuthority.RootKey)
	defer clear(peerAuthority.RootKey)
	senderDTO, receiverDTO, siblingDTO := device(sending, sender.signer.device), device(receiving, recipient.signer.device), device(siblingDevice, sibling)
	defer clear(senderDTO.DeviceKey)
	defer clear(receiverDTO.DeviceKey)
	defer clear(siblingDTO.DeviceKey)
	input := map[string]any{
		"historyFanout": true, "fanoutCollectSibling": collectSibling, "origin": server.URL, "fanoutConsents": consents,
		"fanoutRecoverReceipt": recoverReceipt,
		"fanoutInteractive":    interactive,
		"fanoutMultiDevice":    interactive && os.Getenv("PAWTALK_QUALIFY_EAR05_MULTIDEVICE") == "1",
		"fanoutReadReceipts":   readReceipts,
		"certPem":              string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})),
		"sender":               senderDTO, "recipient": receiverDTO, "sibling": siblingDTO,
		"senderAuthority": primaryAuthority, "recipientAuthority": peerAuthority, "siblingAuthority": siblingAuthority,
	}
	if alternate {
		input["fanoutAlternate"] = true
		input["fanoutAlternateRetained"] = alternateRetained
		input["siblingInitialRoster"] = recipient.proof
		input["originalRouteExpiresAtMs"] = alternateDeadline
	}
	for _, field := range []string{"senderStorageKey", "recipientStorageKey", "siblingStorageKey"} {
		var key [32]byte
		if _, err := rand.Read(key[:]); err != nil {
			t.Fatal(err)
		}
		input[field] = b64.EncodeToString(key[:])
		clear(key[:])
	}
	if os.Getenv("PAWTALK_QUALIFY_INDEPENDENT_PROCESS_CONSENT") == "1" {
		runRelayFanoutIndependentProcessesConsent(t, ctx, electron, input)
		return
	}
	var result relayFanoutNativeResult
	runRelayFanoutElectron(t, ctx, electron, input, &result)
	if readReceipts != (result.ReadReceipt != nil) {
		t.Fatal("unexpected native read receipt result")
	}
	if alternate {
		verifyRelayAlternateFanout(t, ctx, fixture, sending.Device, receiving.Device, siblingDevice.Device, observed, broker, result)
		return
	}
	if interactive {
		if os.Getenv("PAWTALK_QUALIFY_EAR05_MULTIDEVICE") == "1" {
			if !result.MultiDeviceConflict {
				t.Fatal("native same-profile devices did not expose the unresolved vote conflict")
			}
			observed.mu.Lock()
			packetCount := len(observed.historyPackets)
			observed.mu.Unlock()
			if packetCount < 7 {
				t.Fatalf("expected root fanout and three signed vote submissions, saw %d HTTPS packets", packetCount)
			}
			packets, err := broker.verifiedPackets(ctx)
			if err != nil || len(packets) < 7 {
				t.Fatalf("expected retained authenticated root/vote ciphertext: count=%d, err=%v", len(packets), err)
			}
			t.Log("same-profile vote conflict remained after one device cast a resolving vote without the sibling's event head")
			return
		}
		verifyRelayInteractiveFanout(t, ctx, sending.Device, receiving.Device, siblingDevice.Device, observed, broker, result)
		return
	}
	var bootstrapDigest string
	if collectSibling {
		bootstrapDigest = verifyRelayFanoutCollectedConsent(t, ctx, fixture, siblingDevice.Device, observed, consents[0].Digest)
	}
	var recoveredReceiptDigest string
	if recoverReceipt {
		var ciphertext []byte
		err := fixture.store.db.QueryRowContext(ctx, `SELECT ciphertext FROM main.relay_consent_signal_receipts
			WHERE relay_id=? AND generation_id=? AND consent_digest=?`, fixture.scope.RelayID, fixture.scope.GenerationID, bootstrapDigest).Scan(&ciphertext)
		observed.mu.Lock()
		blockedCount := observed.blockedReceiptCount
		observed.mu.Unlock()
		if err != nil || len(ciphertext) < 2 || blockedCount == 0 {
			t.Fatalf("expected a saved receipt with its ordinary route blocked: count=%d error=%v", blockedCount, err)
		}
		recovered := sha256.Sum256(ciphertext)
		recoveredReceiptDigest = hex.EncodeToString(recovered[:])
		clear(ciphertext)
	}
	verifyRelayFanoutNativeResult(t, ctx, sending.Device, receiving.Device, siblingDevice.Device,
		fixture.scope.GenerationID, bootstrapDigest, recoveredReceiptDigest, observed, broker, result)
}

func verifyRelayFanoutCollectedConsent(t *testing.T, ctx context.Context, fixture *relaySessionTestFixture,
	sibling relayDirectRoutePairDevice, observed *relayFirstContactLostReply, anchorDigest string,
) string {
	t.Helper()
	observed.mu.Lock()
	replies := append([]bool(nil), observed.consentReplies...)
	digest := observed.confirmedDigest
	observed.mu.Unlock()
	if len(replies) < 2 || replies[0] || !replies[len(replies)-1] || !validHexID(digest, 64) || digest == anchorDigest {
		t.Fatalf("signed sibling collection did not require two confirmations on its own offer: %v", replies)
	}
	var collected, offers, directions int
	if err := fixture.store.db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM main.relay_sibling_consent_collections WHERE relay_id=? AND generation_id=?
		 AND target_profile=? AND target_device=? AND json_extract(body,'$.OfferDigest')=?),
		(SELECT count(*) FROM main.relay_direct_consent_offers WHERE relay_id=? AND generation_id=?
		 AND request_id LIKE 'sibling:%' AND terms_digest=?),
		(SELECT count(*) FROM main.relay_direct_route_permissions WHERE relay_id=? AND generation_id=?
		 AND revoked=0 AND revision=1 AND (sender_device_id=? OR recipient_device_id=?))`,
		fixture.scope.RelayID, fixture.scope.GenerationID, sibling.ProfileID, sibling.DeviceID, digest,
		fixture.scope.RelayID, fixture.scope.GenerationID, digest,
		fixture.scope.RelayID, fixture.scope.GenerationID, sibling.DeviceID, sibling.DeviceID).Scan(&collected, &offers, &directions); err != nil ||
		collected != 1 || offers != 1 || directions != 2 {
		t.Fatalf("unexpected collected sibling authority: collection=%d offer=%d directions=%d, %v", collected, offers, directions, err)
	}
	return digest
}

type relayFanoutNativeReceipt struct {
	RecipientDeviceID string `json:"recipientDeviceId"`
	EnvelopeID        string `json:"envelopeId"`
	CiphertextDigest  string `json:"ciphertextDigest"`
	ReceiptDigest     string `json:"receiptDigest"`
}

type relayFanoutNativeResult struct {
	MessageID                   string                       `json:"fanoutMessageId"`
	Receipts                    []relayFanoutNativeReceipt   `json:"fanoutReceipts"`
	InteractiveReceipts         [][]relayFanoutNativeReceipt `json:"fanoutInteractiveReceipts"`
	MultiDeviceConflict         bool                         `json:"fanoutMultiDeviceConflict"`
	ReadReceipt                 *relayFanoutReadReceipt      `json:"fanoutReadReceipt"`
	TextRetryReceipts           []relayFanoutNativeReceipt   `json:"textRetryReceipts"`
	TextMutationReceipts        [][]relayFanoutNativeReceipt `json:"textMutationReceipts"`
	SharedPinReceipts           []relayFanoutNativeReceipt   `json:"sharedPinReceipts"`
	SharedUnpinReceipt          *relayFanoutNativeReceipt    `json:"sharedUnpinReceipt"`
	NotificationPolicyQualified bool                         `json:"notificationPolicyQualified"`
}

type relayFanoutReadReceipt struct {
	EnvelopeID string `json:"envelopeId"`
	Digest     string `json:"digest"`
}

func runRelayFanoutIndependentProcessesConsent(t *testing.T, ctx context.Context, electron string, input map[string]any) {
	t.Helper()
	script, err := filepath.Abs(filepath.Join("..", "client", "windows", "tests", "friends-direct-independent-processes-native.cjs"))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(payload)
	directory := t.TempDir()
	type result struct {
		Status    string `json:"status"`
		Role      string `json:"role"`
		PID       int    `json:"pid"`
		ProfileID string `json:"profileId"`
	}
	type completed struct {
		role       string
		result     result
		err        error
		diagnostic string
	}
	finished := make(chan completed, 3)
	for _, role := range []string{"sender", "recipient", "sibling"} {
		go func(role string) {
			command := exec.CommandContext(ctx, electron, script)
			hideWindow(command)
			command.Env = append(os.Environ(), "PAWTALK_TEST_SIGNAL_RELAY_DIRECTORY="+directory,
				"PAWTALK_TEST_FANOUT_ROLE="+role)
			command.Stdin = bytes.NewReader(payload)
			var diagnostics bytes.Buffer
			command.Stderr = &diagnostics
			output, err := command.Output()
			var parsed result
			if err == nil {
				err = json.Unmarshal(bytes.TrimSpace(output), &parsed)
			}
			finished <- completed{role: role, result: parsed, err: err, diagnostic: diagnostics.String()}
		}(role)
	}
	seen := map[string]result{}
	for range 3 {
		one := <-finished
		if one.err != nil || one.result.Status != "independent-process-direct-consent" || one.result.Role != one.role {
			t.Fatalf("%s native consent child: %+v, %v\n%s", one.role, one.result, one.err, one.diagnostic)
		}
		seen[one.role] = one.result
	}
	if seen["sender"].PID == seen["recipient"].PID || seen["sender"].PID == seen["sibling"].PID ||
		seen["recipient"].PID == seen["sibling"].PID ||
		seen["sender"].ProfileID == seen["recipient"].ProfileID {
		t.Fatal("direct consent did not use independent Electron processes and Friends profiles")
	}
}

func runRelayFanoutElectron(t *testing.T, ctx context.Context, electron string, input map[string]any, result *relayFanoutNativeResult) {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("..", "client", "windows", "tests", "dm-first-contact-relay-native.cjs"))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(payload)
	command := exec.CommandContext(ctx, electron, path)
	hideWindow(command)
	command.Env = append(os.Environ(), "PAWTALK_TEST_SIGNAL_RELAY_DIRECTORY="+t.TempDir())
	command.Stdin = bytes.NewReader(payload)
	var diagnostics bytes.Buffer
	command.Stderr = &diagnostics
	output, err := command.Output()
	if err != nil {
		t.Fatalf("native Relay fanout failed: %v\n%s", err, diagnostics.String())
	}
	if err := json.Unmarshal(output, result); err != nil || !validHexID(result.MessageID, 64) {
		t.Fatal("native Relay fanout did not report one logical message")
	}
	if os.Getenv("PAWTALK_QUALIFY_TEXT_RETRY") == "1" && len(result.TextRetryReceipts) != 2 {
		t.Fatal("native Relay fanout did not complete the expired text retry")
	}
	if os.Getenv("PAWTALK_QUALIFY_FRIENDS_TOAST") == "1" && !result.NotificationPolicyQualified {
		t.Fatal("native Relay fanout did not qualify protected notification policy")
	}
	if os.Getenv("PAWTALK_QUALIFY_TEXT_MUTATION") == "1" && len(result.TextMutationReceipts) != 2 {
		t.Fatal("native Relay fanout did not qualify edit and deletion")
	}
	if os.Getenv("PAWTALK_QUALIFY_SHARED_PINS") == "1" && (len(result.SharedPinReceipts) != 2 || result.SharedUnpinReceipt == nil) {
		t.Fatal("native Relay fanout did not qualify both directions of shared pins")
	}
}

func verifyRelayAlternateFanout(t *testing.T, ctx context.Context, fixture *relaySessionTestFixture,
	sender, removed, target relayDirectRoutePairDevice, observed *relayFirstContactLostReply,
	broker relaySignalQualificationBroker, result relayFanoutNativeResult,
) {
	t.Helper()
	if len(result.Receipts) != 1 || len(result.InteractiveReceipts) != 0 {
		t.Fatal("native alternate route did not report exactly one device receipt")
	}
	receipt := result.Receipts[0]
	if receipt.RecipientDeviceID != target.DeviceID || receipt.RecipientDeviceID == removed.DeviceID {
		t.Fatal("native alternate route used the retired device address")
	}
	var digest string
	if err := fixture.store.db.QueryRowContext(ctx, `SELECT terms_digest FROM main.relay_direct_route_consent
		WHERE relay_id=? AND generation_id=? AND confirmations=3 AND (first_device=? OR second_device=?)`,
		fixture.scope.RelayID, fixture.scope.GenerationID, target.DeviceID, target.DeviceID).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	expectedID := fanoutPhysicalEnvelopeID("pawtalk-friends-sibling-bootstrap-envelope-v1\x00",
		digest+fixture.scope.GenerationID+sender.ProfileID+sender.DeviceID+target.ProfileID+target.DeviceID)
	if receipt.EnvelopeID != expectedID || receipt.EnvelopeID == result.MessageID {
		t.Fatal("native alternate route did not bind ciphertext to its own consent and device address")
	}
	observed.mu.Lock()
	history := append([]relayNativeHistoryPacket(nil), observed.historyPackets...)
	observed.mu.Unlock()
	want := map[relayNativeHistoryPacket]bool{
		{receipt.EnvelopeID, target.ProfileID, target.DeviceID, receipt.CiphertextDigest, 1}: true,
		{receipt.EnvelopeID, sender.ProfileID, sender.DeviceID, receipt.ReceiptDigest, 1}:    true,
	}
	if len(history) != len(want) {
		t.Fatalf("expected two addressed packets, found %d", len(history))
	}
	for _, row := range history {
		if !want[row] {
			t.Fatal("native alternate route changed ciphertext or used a foreign endpoint")
		}
		delete(want, row)
	}
	packets, err := broker.verifiedPackets(ctx)
	if err != nil || len(packets) != 2 {
		t.Fatalf("unexpected retained ciphertexts: count=%d, err=%v", len(packets), err)
	}
	seen := make(map[string]bool, 2)
	for _, packet := range packets {
		seen[packet] = true
	}
	if len(seen) != 2 || !seen[receipt.CiphertextDigest] || !seen[receipt.ReceiptDigest] {
		t.Fatal("retained broker bytes differ from protected client receipts")
	}
}

func verifyRelayInteractiveFanout(t *testing.T, ctx context.Context, sender, recipient, sibling relayDirectRoutePairDevice,
	observed *relayFirstContactLostReply, broker relaySignalQualificationBroker, result relayFanoutNativeResult,
) {
	t.Helper()
	if len(result.Receipts) != 0 || len(result.InteractiveReceipts) != 2 {
		t.Fatal("expected separate receipt pairs for poll creation and close")
	}
	packets, err := broker.verifiedPackets(ctx)
	if err != nil || len(packets) != 8 {
		t.Fatalf("expected eight authenticated interactive packets, got %d: %v", len(packets), err)
	}
	digests := make(map[string]bool, len(packets))
	for _, digest := range packets {
		digests[digest] = true
	}
	expected := make(map[relayNativeHistoryPacket]bool, len(packets))
	envelopes := make(map[string]bool, 4)
	for _, event := range result.InteractiveReceipts {
		if len(event) != 2 {
			t.Fatal("interactive event did not reach both target devices")
		}
		seen := make(map[string]bool, 2)
		for _, receipt := range event {
			device := receipt.RecipientDeviceID
			if (device != recipient.DeviceID && device != sibling.DeviceID) || seen[device] ||
				!validHexID(receipt.EnvelopeID, 64) || receipt.EnvelopeID == result.MessageID || envelopes[receipt.EnvelopeID] ||
				receipt.CiphertextDigest == receipt.ReceiptDigest || !digests[receipt.CiphertextDigest] || !digests[receipt.ReceiptDigest] {
				t.Fatal("interactive event reported a foreign, repeated or uncommitted device receipt")
			}
			seen[device] = true
			envelopes[receipt.EnvelopeID] = true
			delete(digests, receipt.CiphertextDigest)
			delete(digests, receipt.ReceiptDigest)
			expected[relayNativeHistoryPacket{receipt.EnvelopeID, recipient.ProfileID, device, receipt.CiphertextDigest, 1}] = true
			expected[relayNativeHistoryPacket{receipt.EnvelopeID, sender.ProfileID, sender.DeviceID, receipt.ReceiptDigest, 1}] = true
		}
	}
	observed.mu.Lock()
	defer observed.mu.Unlock()
	seen := make(map[relayNativeHistoryPacket]bool, len(expected))
	for _, packet := range observed.historyPackets {
		if !expected[packet] {
			t.Fatal("interactive fanout altered a packet or used a foreign route")
		}
		// HTTP can retry an identical packet before the recipient's receipt settles.
		seen[packet] = true
	}
	if len(seen) != len(expected) {
		t.Fatal("an interactive device receipt was absent from authenticated Relay traffic")
	}
	t.Logf("interactive fanout observed %d HTTP submissions for %d exact addressed packets", len(observed.historyPackets), len(seen))
}

func fanoutPhysicalEnvelopeID(domain, address string) string {
	raw, err := hex.DecodeString(address)
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(append([]byte(domain), raw...))
	return hex.EncodeToString(digest[:])
}

func verifyRelayFanoutNativeResult(t *testing.T, ctx context.Context, sender, recipient, sibling relayDirectRoutePairDevice,
	generation, bootstrapDigest, recoveredReceiptDigest string, observed *relayFirstContactLostReply, broker relaySignalQualificationBroker, result relayFanoutNativeResult,
) {
	t.Helper()
	if len(result.Receipts) != 2 || len(result.InteractiveReceipts) != 0 {
		t.Fatal("native Relay fanout did not report two addressed text receipts")
	}
	observed.mu.Lock()
	history := append([]relayNativeHistoryPacket(nil), observed.historyPackets...)
	observed.mu.Unlock()
	packets, err := broker.verifiedPackets(ctx)
	expectedPackets := 4
	if recoveredReceiptDigest != "" {
		expectedPackets--
	}
	if result.ReadReceipt != nil {
		expectedPackets++
	}
	additionalAttempts := result.TextMutationReceipts
	if len(result.TextRetryReceipts) != 0 {
		additionalAttempts = append(additionalAttempts, result.TextRetryReceipts)
	}
	if len(result.SharedPinReceipts) != 0 {
		additionalAttempts = append(additionalAttempts, result.SharedPinReceipts)
	}
	if result.SharedUnpinReceipt != nil {
		expectedPackets += 2
	}
	for _, receipts := range additionalAttempts {
		expectedPackets += 2 * len(receipts)
	}
	if err != nil || len(packets) != expectedPackets {
		t.Fatalf("expected %d ciphertexts, got %d, %v", expectedPackets, len(packets), err)
	}
	brokerDigests := make(map[string]bool, len(packets))
	for _, digest := range packets {
		brokerDigests[digest] = true
	}
	expected := make(map[relayNativeHistoryPacket]bool, 4)
	seen := make(map[string]bool, 2)
	for _, receipt := range result.Receipts {
		device := receipt.RecipientDeviceID
		recovered := recoveredReceiptDigest != "" && device == sibling.DeviceID
		validReceipt := brokerDigests[receipt.ReceiptDigest]
		if recovered {
			validReceipt = receipt.ReceiptDigest == recoveredReceiptDigest && !validReceipt
		}
		if (device != recipient.DeviceID && device != sibling.DeviceID) || seen[device] ||
			!brokerDigests[receipt.CiphertextDigest] || !validReceipt {
			t.Fatal("native Relay fanout returned a foreign, repeated or uncommitted device receipt")
		}
		domain := "pawtalk-friends-text-recipient-v1\x00"
		address := sender.ProfileID + sender.DeviceID + recipient.ProfileID + device + result.MessageID
		if bootstrapDigest != "" && device == sibling.DeviceID {
			domain = "pawtalk-friends-sibling-bootstrap-envelope-v1\x00"
			address = bootstrapDigest + generation + sender.ProfileID + sender.DeviceID + sibling.ProfileID + sibling.DeviceID
		}
		if receipt.EnvelopeID != fanoutPhysicalEnvelopeID(domain, address) || receipt.EnvelopeID == result.MessageID {
			t.Fatal("native Relay fanout did not use the exact device-bound physical envelope ID")
		}
		seen[device] = true
		expected[relayNativeHistoryPacket{receipt.EnvelopeID, recipient.ProfileID, device, receipt.CiphertextDigest, 1}] = true
		if !recovered {
			expected[relayNativeHistoryPacket{receipt.EnvelopeID, sender.ProfileID, sender.DeviceID, receipt.ReceiptDigest, 1}] = true
		}
		if control := result.ReadReceipt; control != nil && device == recipient.DeviceID {
			address := receipt.EnvelopeID + sender.ProfileID + sender.DeviceID + recipient.ProfileID + device + result.MessageID + receipt.CiphertextDigest
			want := fanoutPhysicalEnvelopeID("pawtalk-friends-read-receipt-v1\x00", address)
			if control.EnvelopeID != want || !brokerDigests[control.Digest] {
				t.Fatal("read control was not tied to the original exact addressed text copy")
			}
			expected[relayNativeHistoryPacket{control.EnvelopeID, sender.ProfileID, sender.DeviceID, control.Digest, 1}] = true
		}
	}
	seenEnvelopes := map[string]bool{result.Receipts[0].EnvelopeID: true, result.Receipts[1].EnvelopeID: true}
	for _, receipts := range additionalAttempts {
		if len(receipts) != 2 {
			t.Fatal("an additional text attempt did not return two addressed receipts")
		}
		clear(seen)
		for _, receipt := range receipts {
			device := receipt.RecipientDeviceID
			if (device != recipient.DeviceID && device != sibling.DeviceID) || seen[device] ||
				!validHexID(receipt.EnvelopeID, 64) || receipt.EnvelopeID == result.MessageID ||
				seenEnvelopes[receipt.EnvelopeID] ||
				!brokerDigests[receipt.CiphertextDigest] || !brokerDigests[receipt.ReceiptDigest] {
				t.Fatal("an additional text attempt returned a foreign, repeated or uncommitted packet")
			}
			seen[device] = true
			seenEnvelopes[receipt.EnvelopeID] = true
			expected[relayNativeHistoryPacket{receipt.EnvelopeID, recipient.ProfileID, device, receipt.CiphertextDigest, 1}] = true
			expected[relayNativeHistoryPacket{receipt.EnvelopeID, sender.ProfileID, sender.DeviceID, receipt.ReceiptDigest, 1}] = true
		}
	}
	if receipt := result.SharedUnpinReceipt; receipt != nil {
		if receipt.RecipientDeviceID != sender.DeviceID || !validHexID(receipt.EnvelopeID, 64) ||
			seenEnvelopes[receipt.EnvelopeID] || receipt.EnvelopeID == result.MessageID ||
			!brokerDigests[receipt.CiphertextDigest] || !brokerDigests[receipt.ReceiptDigest] {
			t.Fatal("reverse unpin was not attached to its exact committed recipient and ciphertext")
		}
		expected[relayNativeHistoryPacket{receipt.EnvelopeID, sender.ProfileID, sender.DeviceID, receipt.CiphertextDigest, 1}] = true
		expected[relayNativeHistoryPacket{receipt.EnvelopeID, recipient.ProfileID, recipient.DeviceID, receipt.ReceiptDigest, 1}] = true
	}
	if len(expected) != expectedPackets || len(brokerDigests) != expectedPackets || result.Receipts[0].EnvelopeID == result.Receipts[1].EnvelopeID {
		t.Fatal("fanout physical envelopes or encrypted digests overlap")
	}
	for _, packet := range history {
		if !expected[packet] {
			t.Fatal("native Relay fanout altered a packet or used a foreign route")
		}
	}
	for _, packet := range history {
		delete(expected, packet)
	}
	if len(expected) != 0 {
		t.Fatal("a protected device receipt was absent from authenticated Relay traffic")
	}
}
