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
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayMailboxHTTPClientDevice struct {
	Expected  relaySessionClientExpectation `json:"expected"`
	DeviceKey []byte                        `json:"deviceKey"`
}

func TestRelayMailboxNodeClientHTTPS(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is not installed; run Relay mailbox HTTPS verification on the Client verification host")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	fixture := newRelayRosterTestFixture(t)
	now := time.Now().Truncate(time.Millisecond)
	fixture.now = now
	scope := fixture.scope
	sender, recipient, sibling := newTestMemberSigner(61), newTestMemberSigner(62), newTestMemberSigner(63).device
	senderProof := signTestRelayRoster(t, sender.root, sender.device, verifiedRelayRoster{}, now)
	recipientProof := signTestRelayRoster(t, recipient.root, recipient.device, verifiedRelayRoster{}, now, sibling)
	senderRoster, recipientRoster := verifiedTestRelayRoster(t, senderProof), verifiedTestRelayRoster(t, recipientProof)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: scope, maxRows: 32}
	genesis := testRelayAuthorityGenesis(t, fixture, authority)
	mutation := func(ctx context.Context, tx *sql.Tx) error {
		for _, entry := range []struct {
			roster verifiedRelayRoster
			proof  relayRosterProof
			grant  string
		}{
			{senderRoster, senderProof, "https-sender-grant"},
			{recipientRoster, recipientProof, "https-recipient-grant"},
		} {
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
		return nil
	}
	head, err := authority.plan(ctx, genesis, strings.Repeat("b", 64), mutation)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.commitPrepared(ctx, genesis, head, mutation); err != nil {
		t.Fatal(err)
	}
	rosterAuthority := relayRosterSessionAuthority(func(_ context.Context, _ membershipIdentityQuery,
		askedScope relaypolicy.FriendCodeScope, claim relaySessionClaim, _ relayRequestScope, at time.Time) (relayRosterSessionWindow, error) {
		window := relayRosterSessionWindow{Scope: askedScope, Head: claim.RosterHead, ExpiresMS: at.Add(2 * time.Minute).UnixMilli()}
		switch claim.ProfileID {
		case senderRoster.profileID:
			window.GrantID, window.Allowed = "https-sender-grant", relayDirectSend
		case recipientRoster.profileID:
			window.GrantID, window.Allowed = "https-recipient-grant", relayDirectReceive
		default:
			return relayRosterSessionWindow{}, errRelayRosterDenied
		}
		return window, nil
	})
	fixture.limits.ChallengeTTL = 10 * time.Second
	runtime, err := newRelaySessionRuntime(fixture.store, scope, fixture.limits, time.Now, rosterAuthority)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.stop()
	_, _, secret, _ := relayHostObservationFixture()
	gate := &relayAuthorityGate{authority: authority, runtime: runtime, project: "pawtalk-012345abcdef",
		secret: secret, clock: time.Now, observe: func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			if request.Head != head {
				return relayHostObservationResponse{}, errors.New("unexpected sealed mailbox authority")
			}
			return validRelayHostTestResponse(t, secret, request), nil
		},
	}
	broker := &relayFriendRequestTestBroker{}
	senderID, recipientID := senderProof.Approval.WriterDevice, recipientProof.Approval.WriterDevice
	mailbox := relayDeviceMailbox{gate: gate, broker: broker, maxTTL: time.Minute,
		limits: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 2},
		authorize: func(_ context.Context, _ membershipIdentityQuery, askedScope relaypolicy.FriendCodeScope,
			address relaypolicy.DeviceEnvelopeAddress, at time.Time) (relayDirectRouteWindow, error) {
			if askedScope != scope || address.SenderID != senderRoster.profileID || address.SenderDeviceID != senderID ||
				address.RecipientID != recipientRoster.profileID || address.RecipientDeviceID != recipientID {
				return relayDirectRouteWindow{}, errRelayDirectRouteDenied
			}
			return relayDirectRouteWindow{RecipientGrantID: "https-recipient-grant", ExpiresAt: at.Add(2 * time.Minute)}, nil
		},
	}
	certificate, _, err := roomCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(certificate.Certificate[0])
	fingerprint := hex.EncodeToString(pin[:])
	testServer := httptest.NewUnstartedServer(newRelayMailboxHTTPHandler(mailbox, 2))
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
	ciphertext := []byte("synthetic opaque mailbox packet\x00\xff")
	input, err := json.Marshal(struct {
		Origin      string                       `json:"origin"`
		CertPEM     string                       `json:"certPem"`
		Sender      relayMailboxHTTPClientDevice `json:"sender"`
		Recipient   relayMailboxHTTPClientDevice `json:"recipient"`
		Sibling     relayMailboxHTTPClientDevice `json:"sibling"`
		EnvelopeID  string                       `json:"envelopeId"`
		ExpiresAtMS int64                        `json:"expiresAtMs"`
		Ciphertext  []byte                       `json:"ciphertext"`
	}{
		Origin: testServer.URL, CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})),
		Sender: device(senderRoster, sender.device, relayDirectSend), Recipient: device(recipientRoster, recipient.device, relayDirectReceive),
		Sibling: device(recipientRoster, sibling, relayDirectReceive), EnvelopeID: envelopeID,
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
