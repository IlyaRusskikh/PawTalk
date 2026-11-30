package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"

	"golang.org/x/sys/windows"
)

func runWindowsRelayStandaloneFixture(t *testing.T, inherited, rawBinding, genesis, directory, port, livekit, installedRoot string, managedInput bool) {
	t.Helper()
	if !filepath.IsAbs(directory) || (installedRoot == "" && filepath.Base(directory) != "fixture-server") || !filepath.IsAbs(livekit) {
		t.Fatal("invalid standalone fixture paths")
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1024 || number > 65532 {
		t.Fatal("invalid fixture port")
	}
	handle, err := strconv.ParseUint(inherited, 10, 64)
	if err != nil || uint64(windows.Handle(handle)) != handle {
		t.Fatal("invalid fixture bootstrap handle", err)
	}
	binding, err := parseRelayStartupBinding(rawBinding)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PAWTALK_DATA_DIR", directory)
	t.Setenv("PAWTALK_LIVEKIT_EXECUTABLE", livekit)
	t.Setenv("TMP", directory)
	t.Setenv("TEMP", directory)
	standalonePort = number
	mediaAddress = fmt.Sprintf("http://127.0.0.1:%d", number+3)
	state, err := createState("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	certificate, fingerprint, err := stateCertificate(state)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	if managedInput {
		if os.Getenv("PAWTALK_MANAGED_STDIN") != "true" {
			t.Fatal("managed Server did not receive its launch environment")
		}
		shutdown, stop := standaloneShutdownContext()
		defer stop()
		defer context.AfterFunc(shutdown, cancel)()
	}
	store, err := openMembershipStore(filepath.Join(directory, "membership.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	member := newTestMemberSigner(1)
	owner := protectedSelfhostOwner{
		ProfileKey:   hex.EncodeToString(member.root.Public().(ed25519.PublicKey)),
		DeviceKey:    hex.EncodeToString(member.device.Public().(ed25519.PublicKey)),
		AgreementKey: testRecipientKey(t, 13), Nickname: "Standalone fixture", DeviceLabel: "Local device",
	}
	prepared, err := prepareProtectedSelfhost(ctx, store, fingerprint, owner)
	if err != nil {
		t.Fatal(err)
	}
	runtime, _, err := prepared.activate(ctx, store, signProtectedSelfhostFixture(t, prepared.offer, fingerprint, owner.AgreementKey, member))
	if err != nil {
		t.Fatal(err)
	}
	claim := relaySessionClaim{ProfileID: strings.Repeat("4", 64), DeviceID: strings.Repeat("5", 64),
		RosterHead: strings.Repeat("6", 64), Scopes: relayDirectReceive}
	scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
	// Only this synthetic account and exact challenge can reach the fixture
	// session policy. There is no send policy or production admission here.
	consent := standaloneConsentFixturePolicy()
	policy := standaloneRelayPolicy{
		sessions: relaySessionLimits{MaxActive: 2, MaxPending: 2, ChallengeTTL: 10 * time.Second, SessionTTL: 20 * time.Second},
		authorize: func(_ context.Context, _ membershipIdentityQuery, candidate relaypolicy.FriendCodeScope,
			asked relaySessionClaim, operations relayRequestScope, now time.Time) (relaySessionAuthority, error) {
			if candidate != scope || asked != claim || operations != relayDirectReceive {
				return relaySessionAuthority{}, errRelaySessionDenied
			}
			return relaySessionAuthority{Scope: scope, Allowed: relayDirectReceive, GrantID: strings.Repeat("7", 64),
				DeviceKey: [ed25519.PublicKeySize]byte(member.device.Public().(ed25519.PublicKey)),
				ExpiresMS: now.Add(time.Minute).UnixMilli()}, nil
		},
		friendRequest: consent.friendRequest, signalPreKeys: consent.signalPreKeys, directConsent: consent.directConsent,
		broker: &relayFriendRequestTestBroker{},
		queue:  relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 2},
		maxTTL: time.Minute, maxInFlight: 2,
		attachments: &standaloneRelayAttachmentPolicy{limits: relaypolicy.AttachmentLimits{
			MaxAttachmentBytes: 64, MaxReservedBytes: 128, MaxReservations: 2, MaxRetainedReservations: 4,
			MaxSenderReservedBytes: 64, MaxSenderReservations: 1, MaxSenderRetained: 2, MaxTTL: time.Minute,
		}},
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.WriteFile(filepath.Join(directory, "fixture-tls.pem"), []byte(state.Certificate), 0600); err != nil {
		t.Fatal(err)
	}
	go func() {
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if _, err := os.Stat(filepath.Join(directory, "fixture-stop")); err == nil {
					cancel()
					return
				}
			}
		}
	}()
	policy, exchangeDevices := enhancedManagedRelayExchangePolicy(t, policy, scope)
	ready := make(chan relayDeviceMailbox, 1)
	relayOwner := provisionedManagedRelayExchangeOwner(func(ctx context.Context, store *membershipStore, _ string) (*relayMailboxHTTPHandler, func(), error) {
		if installedRoot != "" {
			return prepareStandaloneWindowsInstalledRelay(ctx, store, installedRoot, directory, windows.Handle(handle), user.User.Sid,
				binding, genesis, policy, func(file windows.Handle, _ bool) bool {
					descriptor, err := windows.GetSecurityInfo(file, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
					if err != nil {
						return false
					}
					owner, _, err := descriptor.Owner()
					return err == nil && owner != nil && owner.Equals(user.User.Sid)
				})
		}
		return prepareStandaloneWindowsRelay(ctx, store, windows.Handle(handle), user.User.Sid, binding, genesis, policy)
	}, exchangeDevices, ready)
	ended := make(chan error, 1)
	go func() {
		ended <- serveStandaloneRuntimeForOwner(ctx, runtime, state, certificate, directory, relayOwner, listener)
	}()
	defer func() {
		cancel()
		if err := <-ended; err != nil {
			t.Error(err)
		}
	}()
	waitManagedRelayFixtureMarker(t, ctx, filepath.Join(directory, "fixture-start-exchange"))
	verifyManagedStandaloneRelayExchange(t, ctx, listener.Addr().String(), certificate, waitManagedRelayExchangeMailbox(t, ctx, ready), exchangeDevices)
	if err := os.WriteFile(filepath.Join(directory, "fixture-exchange-verified"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	<-ctx.Done()
	if managedInput && ctx.Err() != context.Canceled {
		t.Fatal("managed stop did not cancel the Server before its deadline")
	}
}
