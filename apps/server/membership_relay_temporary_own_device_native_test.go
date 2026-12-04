//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

type temporaryOwnDeviceNativeTrace struct {
	mu       sync.Mutex
	accepted map[string]int
	rejected map[string]int
	votes    map[string]int
	targets  map[string]bool
}

func newTemporaryOwnDeviceNativeTrace() *temporaryOwnDeviceNativeTrace {
	return &temporaryOwnDeviceNativeTrace{accepted: make(map[string]int), rejected: make(map[string]int),
		votes: make(map[string]int), targets: make(map[string]bool)}
}

type temporaryOwnDeviceNativeResponse struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
	record bool
}

func (response *temporaryOwnDeviceNativeResponse) Unwrap() http.ResponseWriter {
	return response.ResponseWriter
}

func (response *temporaryOwnDeviceNativeResponse) WriteHeader(status int) {
	if response.status == 0 {
		response.status = status
	}
	response.ResponseWriter.WriteHeader(status)
}

func (response *temporaryOwnDeviceNativeResponse) Write(data []byte) (int, error) {
	if response.status == 0 {
		response.status = http.StatusOK
	}
	if response.record && response.body.Len()+len(data) <= 256 {
		response.body.Write(data)
	}
	return response.ResponseWriter.Write(data)
}

func (trace *temporaryOwnDeviceNativeTrace) wrap(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.URL.Path != relayMailboxHTTPPath {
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
			RecipientDeviceID string `json:"recipientDeviceId"`
		}
		_ = json.Unmarshal(raw, &wire)
		request.Body = io.NopCloser(bytes.NewReader(raw))
		response := &temporaryOwnDeviceNativeResponse{ResponseWriter: writer, record: wire.Op == "confirmTemporaryOwnDeviceConsent"}
		handler.ServeHTTP(response, request)
		trace.mu.Lock()
		defer trace.mu.Unlock()
		if response.status != http.StatusOK {
			trace.rejected[fmt.Sprintf("%s/%d", wire.Op, response.status)]++
			return
		}
		trace.accepted[wire.Op]++
		switch wire.Op {
		case "confirmTemporaryOwnDeviceConsent":
			var vote relayTemporaryOwnDeviceConsentReply
			if json.Unmarshal(response.body.Bytes(), &vote) == nil {
				trace.votes[vote.Status]++
			}
		case "submitOwnDeviceSync":
			trace.targets[wire.RecipientDeviceID] = true
		}
	})
}

func assertTemporaryOwnDeviceNativeRoom(t *testing.T, ctx context.Context, relay *relayMailboxHTTPHandler,
	scope relaypolicy.FriendCodeScope, roster verifiedRelayRoster, grant relayProtectedEnrollmentGrant,
	writer, replica ed25519.PrivateKey, writerCommunity, replicaCommunity protectedSessionReceipt, revoked bool,
) {
	t.Helper()
	gate := relay.mailbox.gate
	store := gate.runtime.store
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		for _, device := range []struct {
			paw       ed25519.PrivateKey
			community protectedSessionReceipt
		}{{writer, writerCommunity}, {replica, replicaCommunity}} {
			actor := relayDirectRoutePairParticipant{Device: relayDirectRoutePairDevice{ProfileID: roster.profileID,
				DeviceID: publicKeyID(device.paw.Public().(ed25519.PublicKey))}, GrantID: grant.GrantID, RosterHead: roster.head}
			witness, err := store.requireRelayTemporaryEnrollment(ctx, tx, scope, actor, gate.clock())
			if err != nil {
				return err
			}
			if witness.CommunityProfileID != device.community.ProfileID || witness.CommunityDeviceID != device.community.DeviceID {
				return errors.New("stored room witness did not come from its own protected Community device")
			}
		}
		key, _, ok := temporaryOwnDeviceConsentKey(roster.profileID, publicKeyID(writer.Public().(ed25519.PublicKey)),
			publicKeyID(replica.Public().(ed25519.PublicKey)))
		if !ok {
			return errors.New("fixture did not create an exact own-device pair")
		}
		directions, err := readTemporaryOwnDevicePermissions(ctx, tx, scope, key)
		if err != nil {
			return err
		}
		approval, err := readTemporaryOwnDeviceApproval(ctx, tx, scope, key)
		if !revoked {
			if !errors.Is(err, sql.ErrNoRows) || directions[0].Revision != 0 || directions[1].Revision != 0 {
				return errors.New("room fixture supplied delivery authority before native confirmation")
			}
			return nil
		}
		if err != nil || !approval.revoked || !validHexID(approval.digest, 64) {
			return errors.New("native revoke did not retire the exact bilateral approval")
		}
		for i, direction := range directions {
			if !direction.Revoked || direction.Revision != approval.revisions[i]+1 ||
				direction.GrantID != grant.GrantID || direction.RosterHead != roster.head {
				return errors.New("native revoke did not retire both exact permission revisions")
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func runTemporaryOwnDeviceNativeHTTPS(t *testing.T, ctx context.Context, electron, dialOrigin string, certificate tls.Certificate,
	fingerprint string, ready protectedSelfhostReady, relay *relayMailboxHTTPHandler, scope relaypolicy.FriendCodeScope,
	proof relayRosterProof, roster verifiedRelayRoster, grant relayProtectedEnrollmentGrant, root, writer, replica ed25519.PrivateKey,
	writerCommunity, replicaCommunity protectedSessionReceipt, trace *temporaryOwnDeviceNativeTrace,
) {
	t.Helper()
	assertTemporaryOwnDeviceNativeRoom(t, ctx, relay, scope, roster, grant, writer, replica, writerCommunity, replicaCommunity, false)
	dial, err := url.Parse(dialOrigin)
	if err != nil || dial.Scheme != "https" || dial.Hostname() != "127.0.0.1" || dial.Port() == "" {
		t.Fatal("temporary room qualification must dial only a pinned loopback listener")
	}
	manifest, err := json.Marshal(map[string]any{
		"dialOrigin": dialOrigin, "origin": "https://10.12.13.14:" + dial.Port(),
		"certPem":        string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})),
		"tlsFingerprint": fingerprint, "serverId": ready.ServerID, "cutoverDigest": ready.CutoverDigest, "anchorDigest": ready.AnchorDigest,
		"relayId": scope.RelayID, "generationId": scope.GenerationID, "roster": proof, "profileId": roster.profileID,
		"rosterHead": roster.head, "grantId": grant.GrantID, "expiresAtMs": grant.ExpiresAtMS,
		"rootSeed": hex.EncodeToString(root.Seed()), "writerSeed": hex.EncodeToString(writer.Seed()), "replicaSeed": hex.EncodeToString(replica.Seed()),
		"writerCommunityDeviceId": writerCommunity.DeviceID, "replicaCommunityDeviceId": replicaCommunity.DeviceID,
		"communityProfileId": writerCommunity.ProfileID,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(manifest)
	script, err := filepath.Abs("../client/windows/tests/dm-own-device-sync-native.cjs")
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, electron, script, "--temporary-relay-https")
	command.Stdin = bytes.NewReader(manifest)
	output, err := command.CombinedOutput()
	if err == nil {
		assertTemporaryOwnDeviceNativeRoom(t, ctx, relay, scope, roster, grant, writer, replica, writerCommunity, replicaCommunity, true)
	}
	trace.mu.Lock()
	defer trace.mu.Unlock()
	if err != nil {
		t.Fatalf("native temporary own-device sync: %v, accepted=%v rejected=%v votes=%v directions=%d\n%s",
			err, trace.accepted, trace.rejected, trace.votes, len(trace.targets), output)
	}
	for _, operation := range []string{"prepareTemporaryOwnDeviceConsent", "publishOwnDeviceSyncIdentity", "lookupOwnDeviceSync",
		"publishOwnDeviceSyncPreKey", "claimOwnDeviceSyncPreKey", "submitOwnDeviceSync", "pendingOwnDeviceSync",
		"fetchOwnDeviceSync", "acknowledgeOwnDeviceSync"} {
		if trace.accepted[operation] == 0 {
			t.Errorf("native temporary room did not use %s through real HTTPS", operation)
		}
	}
	if trace.votes["waiting"] < 1 || trace.votes["active"] < 1 || !trace.targets[publicKeyID(writer.Public().(ed25519.PublicKey))] ||
		!trace.targets[publicKeyID(replica.Public().(ed25519.PublicKey))] {
		t.Errorf("native temporary room failed bilateral consent or two-direction data path: votes=%v directions=%d", trace.votes, len(trace.targets))
	}
	if trace.accepted["revokeTemporaryOwnDeviceConsent"] != 1 || trace.rejected["pendingOwnDeviceSync/403"] < 1 {
		t.Errorf("native temporary room did not observe revoke and remote session denial: accepted=%v rejected=%v", trace.accepted, trace.rejected)
	}
	t.Logf("temporary room HTTPS observed votes=%v packet directions=%d accepted=%v\n%s", trace.votes, len(trace.targets), trace.accepted, output)
}
