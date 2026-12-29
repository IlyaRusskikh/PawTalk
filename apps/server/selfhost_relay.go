package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"os"
	"path"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"pawtalk/server/internal/relaypolicy"
)

// Reuse the Community socket without expanding the temporary Relay to a
// general internet endpoint. RFC 1918 or loopback is an ingress limit, never
// evidence of membership, Relay admission or consent.
func restrictTemporarySelfhostRelay(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := path.Clean(r.URL.Path)
		if name == relayMailboxHTTPPath || name == relayTypingHTTPPath || name == relayCapabilityPath || name == relayInvitationUsePath ||
			relayEnrollmentHTTPNamespace(name) || relayOperatorHTTPNamespace(name) {
			remote, _, err := net.SplitHostPort(r.RemoteAddr)
			ip := net.ParseIP(remote)
			if err != nil || ip == nil || (!ip.IsLoopback() && (ip.To4() == nil || !ip.IsPrivate())) {
				http.NotFound(w, r)
				return
			}
		}
		handler.ServeHTTP(w, r)
	})
}

func openTemporaryEmbeddedRelayBroker(ctx context.Context, directory string, scope relaypolicy.FriendCodeScope,
	budget relaypolicy.DeviceMailboxBrokerBudget, maxEnvelopeBytes int64, firstContact *relaypolicy.FirstContactBrokerBudget) (*embeddedRelayBroker, error) {
	return openEmbeddedRelayBrokerStream(ctx, directory, scope, budget, maxEnvelopeBytes, firstContact, jetstream.MemoryStorage, true)
}

func temporarySelfhostRelayPolicy() standaloneRelayPolicy {
	const profiles = 16
	const envelopeBytes = 64 << 10
	const roomLifetime = 30 * time.Minute
	const ordinaryScopes = relayRequestSubmit | relayRequestReceive | relayDirectSend | relayDirectReceive
	direct := relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: envelopeBytes, MaxReservedBytes: 3 << 20,
		MaxReservations: 128, MaxRetainedReservations: 256}
	direct.DeviceBrokerBudget = &relaypolicy.DeviceMailboxBrokerBudget{MaxRecords: 256,
		MaxBytes:             direct.MaxReservedBytes + 256*(relayBrokerMinPayloadCharge+relayBrokerMinMarkerCharge),
		PayloadOverheadBytes: relayBrokerMinPayloadCharge, MarkerBytes: relayBrokerMinMarkerCharge}
	selected := relayLedgerSessionAuthority(ordinaryScopes)
	digest := sha256.Sum256([]byte("pawtalk-selfhost-volatile-members-only-v1"))
	return standaloneRelayPolicy{
		embeddedBroker: true, volatileBroker: true, queue: direct, maxTTL: 2 * time.Minute, maxInFlight: 8,
		openEmbeddedPayload: func(relaypolicy.FriendCodeScope) (standaloneRelayEmbeddedPayload, error) {
			directory, err := os.MkdirTemp("", "pawtalk-relay-volatile-")
			if err != nil {
				return standaloneRelayEmbeddedPayload{}, err
			}
			return standaloneRelayEmbeddedPayload{brokerDir: directory, close: func() { _ = os.RemoveAll(directory) }}, nil
		},
		sessions: relaySessionLimits{MaxActive: 64, MaxPending: 16, ChallengeTTL: 10 * time.Second, SessionTTL: 30 * time.Second},
		authorize: func(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
			claim relaySessionClaim, required relayRequestScope, now time.Time) (relaySessionAuthority, error) {
			return selected(ctx, tx, scope, claim, required, relaySessionGrantSelection{}, now)
		},
		friendRequest: &relayFriendRequestPolicy{
			limits: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: envelopeBytes, MaxReservedBytes: 1 << 20,
				MaxReservations: 32, MaxRetainedReservations: 64},
			maxTTL: 2 * time.Minute, resolutions: true,
			issuance: &relaypolicy.FriendCodeLimits{MaxStoredCodes: 64, MaxUsesPerCode: 1, MaxLifetime: 5 * time.Minute},
		},
		signalPreKeys: &relaySignalPreKeyPolicy{maxTotal: 256, maxPerDevice: 16},
		directConsent: &standaloneRelayDirectConsentPolicy{maxOffers: 64,
			sibling: &relaySiblingConsentHTTPPolicy{maxCollections: 8, collectionTTL: time.Minute},
			candidate: &relayCandidateConsentPolicy{maxPending: 64, maxPendingPerProfile: 4,
				maxOffers: 64, ttl: time.Minute},
			limits: relayDirectConsentLimits{maxPairs: 64, challengeTTL: 15 * time.Second, maxLease: 5 * time.Minute,
				policy: hex.EncodeToString(digest[:])}},
		rosterPublication: &relayRosterPublicationPolicy{maxWindow: 10 * time.Minute, maxStoredProfiles: profiles},
		ownRosterRead:     true,
		enrollment: &relayEnrollmentHTTPPolicy{intentTTL: time.Minute, grantTTL: roomLifetime,
			maxPending: profiles * 2, maxPerSession: 1, admission: relaypolicy.AdmissionPolicy{
				Capacity: relaypolicy.Capacity{TotalProfiles: profiles, ReservedMembers: profiles},
				Grants: relaypolicy.GrantLimits{ActivePerProfile: 1, ActivePerIssuer: profiles,
					StoredRecords: 128, MaxLifetime: roomLifetime},
			}},
	}
}

// Only called after bootstrapProtectedSelfhost accepted the owner's signed
// approval. The existing in-memory database and same effect fence survive
// throughout the room. No file-backed or standalone room can reuse this view.
func prepareTemporarySelfhostRelay(runtimeCtx, ctx context.Context, runtime *protectedRuntime, ready protectedSelfhostReady,
	bootstrap temporaryRelayBootstrap, transport standaloneRelayHostTransport) (*relayMailboxHTTPHandler, func(), error) {
	secret, err := bootstrap.readSecret()
	if err != nil || runtime == nil || runtime.store == nil || runtime.serverID != ready.ServerID ||
		runtime.cutoverDigest != ready.CutoverDigest || runtime.anchorDigest != ready.AnchorDigest ||
		runtime.store.protectedBinding != ready.Binding || !validHexID(ready.AnchorDigest, 64) {
		return nil, nil, errRelayHostObservationDenied
	}
	defer clear(secret[:])
	var filename string
	if err := runtime.store.db.QueryRowContext(ctx, `SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&filename); err != nil || filename != "" {
		return nil, nil, errRelayHostObservationDenied
	}
	store := runtime.store
	if store.temporaryRelayActivation != nil {
		return nil, nil, errRelayHostObservationDenied
	}
	store.temporaryRelayActivation = &ready
	relay, stop, err := prepareStandaloneRelayForOwner(ctx, store, "",
		func(ctx context.Context, live *membershipStore, _ string) (*relayMailboxHTTPHandler, func(), error) {
			return prepareStandaloneRelayWithStartup(runtimeCtx, ctx, live, bootstrap.Binding, bootstrap.Genesis, secret, transport, temporarySelfhostRelayPolicy())
		})
	if err != nil {
		store.temporaryRelayActivation = nil
		return nil, nil, err
	}
	if relay.enrollment == nil || relay.storageClass != "volatile" {
		stop()
		store.temporaryRelayActivation = nil
		return nil, nil, errRelayHostObservationDenied
	}
	if _, err := newProtectedRelayEnrollmentHTTP(runtime, relay.mailbox.gate, *relay.enrollment); err != nil {
		stop()
		store.temporaryRelayActivation = nil
		return nil, nil, err
	}
	relay.temporaryEnrollment = true
	relay.temporaryOwnDeviceConsents = &temporaryOwnDeviceConsents{maximum: 64}
	relay.mailbox.gate.runtime.ownDeviceSync = true
	return relay, stop, nil
}
