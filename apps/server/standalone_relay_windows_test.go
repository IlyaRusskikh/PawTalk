package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"

	"golang.org/x/sys/windows"
)

func runWindowsRelayStandaloneFixture(t *testing.T, inherited, rawBinding, genesis, directory, port, livekit, installedRoot string,
	managedInput, terminalCheckpoint, embedded bool) {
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
	databaseName, processLimit := "membership.db", 25*time.Second
	if terminalCheckpoint {
		databaseName, processLimit = membershipDatabaseFile, time.Minute
		if err := saveState(directory, state); err != nil {
			t.Fatal(err)
		}
	}
	certificate, fingerprint, err := stateCertificate(state)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), processLimit)
	defer cancel()
	if managedInput {
		if os.Getenv("PAWTALK_MANAGED_STDIN") != "true" {
			t.Fatal("managed Server did not receive its launch environment")
		}
		shutdown, stop := standaloneShutdownContext()
		defer stop()
		defer context.AfterFunc(shutdown, cancel)()
	}
	store, err := openMembershipStore(filepath.Join(directory, databaseName))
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

	ownerWithPolicy := func(policy standaloneRelayPolicy) standaloneRelayOwner {
		return func(ctx context.Context, store *membershipStore, _ string) (*relayMailboxHTTPHandler, func(), error) {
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
		}
	}
	if terminalCheckpoint {
		serveWindowsRelayTerminalFixture(t, ctx, runtime, state, certificate, directory, binding, policy, ownerWithPolicy, listener, embedded)
		return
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
	relayOwner := provisionedManagedRelayExchangeOwner(ownerWithPolicy(policy), exchangeDevices, ready)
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

type windowsTerminalFixtureBroker struct {
	*testFinalAggregateRelayBroker
	binding relayHostBinding
	ready   chan struct{}
}

func (broker *windowsTerminalFixtureBroker) freezeFinalRelayBrokerCheckpoint(ctx context.Context,
	request relaySQLiteCheckpointRequest) (relayFinalFrozenBrokerCheckpoint, error) {
	if request.Binding != broker.binding {
		return nil, errRelayAggregateCheckpointInvalid
	}
	select {
	case <-broker.ready:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	broker.request = request
	return broker.testFinalAggregateRelayBroker.freezeFinalRelayBrokerCheckpoint(ctx, request)
}

func serveWindowsRelayTerminalFixture(t *testing.T, ctx context.Context, runtime *protectedRuntime, state serverState,
	certificate tls.Certificate, directory string, binding relayHostBinding, policy standaloneRelayPolicy,
	ownerWithPolicy func(standaloneRelayPolicy) standaloneRelayOwner, listener net.Listener, embedded bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	broker := &windowsTerminalFixtureBroker{
		testFinalAggregateRelayBroker: &testFinalAggregateRelayBroker{
			testAggregateRelayBroker: &testAggregateRelayBroker{relayFriendRequestTestBroker: &relayFriendRequestTestBroker{}},
		},
		binding: binding,
		ready:   make(chan struct{}),
	}
	var exchangeDevices [2]managedRelayExchangeDevice
	brokerLimit := int64(1024)
	if embedded {
		policy.broker = nil
		policy.embeddedBroker = true
		policy.queue.DeviceBrokerBudget = &relaypolicy.DeviceMailboxBrokerBudget{
			MaxRecords: 8, MaxBytes: 8 << 10, PayloadOverheadBytes: 512, MarkerBytes: 512,
		}
		scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
		policy, exchangeDevices = enhancedManagedRelayExchangePolicy(t, policy, scope)
		policy.trackGrantActivity = true
		policy.resourcePressure = &relayPressurePolicy{
			cpuHigh: 100, cpuLow: 99, memoryHigh: 100, memoryLow: 99,
			diskLow: 64 << 20, diskHigh: 128 << 20, interval: time.Second,
		}
		brokerLimit = 64 << 10
	} else {
		policy.broker = broker
	}
	policy.checkpoint = &relayCheckpointWirePolicy{
		maxAttachments:     2,
		maxBrokerBytes:     brokerLimit,
		retainUntilRelease: true,
		requirePaused: func(observed relayHostBinding) error {
			if observed != binding {
				return errRelayCheckpointWireDenied
			}
			return ctx.Err()
		},
	}
	base := ownerWithPolicy(policy)
	ready := make(chan relayDeviceMailbox, 1)
	relayOwner := func(ctx context.Context, store *membershipStore, room string) (*relayMailboxHTTPHandler, func(), error) {
		handler, release, err := base(ctx, store, room)
		if err != nil {
			return nil, nil, err
		}
		broker.gate = handler.mailbox.gate
		close(broker.ready)
		ready <- handler.mailbox
		return handler, release, nil
	}
	if embedded {
		provisioned := provisionedManagedRelayExchangeOwner(base, exchangeDevices, ready)
		relayOwner = func(ctx context.Context, store *membershipStore, room string) (*relayMailboxHTTPHandler, func(), error) {
			handler, stop, err := provisioned(ctx, store, room)
			if err != nil {
				_ = os.WriteFile(filepath.Join(directory, "fixture-checkpoint-start-error"), []byte(err.Error()), 0600)
			}
			return handler, stop, err
		}
	}
	ended := make(chan struct{})
	var serverError error
	go func() {
		serverError = serveStandaloneRuntimeForOwner(ctx, runtime, state, certificate, directory, relayOwner, listener)
		close(ended)
	}()
	defer func() {
		cancel()
		<-ended
		if serverError != nil {
			t.Error(serverError)
		}
	}()
	mailbox := waitManagedRelayExchangeMailbox(t, ctx, ready)
	if embedded {
		deadline := time.Now().Add(8 * time.Second)
		for mailbox.gate.resourcePressure.constrained(time.Now()) {
			if time.Now().After(deadline) {
				t.Fatal("fixture host pressure did not establish a fresh resource observation")
			}
			time.Sleep(50 * time.Millisecond)
		}
		verifyManagedStandaloneRelayExchange(t, ctx, listener.Addr().String(), certificate, mailbox, exchangeDevices)
		if err := mailbox.gate.flushGrantActivity(ctx); err != nil {
			t.Fatalf("persist activity with the current exact Manager fence: %v", err)
		}
		var count int
		if err := mailbox.gate.authority.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM main.relay_grant_activity
			WHERE relay_id=? AND generation_id=? AND connected_ms>0`, binding.RelayID, binding.Generation).Scan(&count); err != nil || count != len(exchangeDevices) {
			t.Fatalf("expected the two exact connected grants in the protected room: %d, %v", count, err)
		}
		broker, ok := mailbox.broker.(*embeddedRelayBroker)
		if !ok {
			t.Fatal("expected qualified embedded broker")
		}
		info, err := broker.stream.Info(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, "fixture-runtime-broker-limit"), []byte(strconv.FormatInt(info.Config.MaxBytes, 10)), 0600); err != nil {
			t.Fatal(err)
		}
	} else {
		peer := managedRelayExchangePeer(t, ctx, listener.Addr().String(), certificate)
		if err := peer.connection.Close(); err != nil {
			t.Fatal(err)
		}
	}
	head, err := mailbox.gate.authority.readStartupHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(head)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "fixture-checkpoint-ready"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	<-ctx.Done()
	if ctx.Err() != context.Canceled {
		t.Fatal("checkpoint Manager did not stop the Server through managed stdin", ctx.Err())
	}
	<-ended
	if embedded {
		realBroker, valid := mailbox.broker.(*embeddedRelayBroker)
		if !valid || realBroker.server != nil || realBroker.stream != nil {
			t.Fatal("qualified Windows Relay did not close the exact embedded broker")
		}
		return
	}
	if !slices.Contains(broker.trace, "verify") || !slices.Contains(broker.trace, "retire") || slices.Contains(broker.trace, "close") {
		t.Fatalf("checkpoint broker was not verified and retired: %v", broker.trace)
	}
}
