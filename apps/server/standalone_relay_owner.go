package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"sync"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// The verified launcher supplies the qualified policies and broker. Proving
// the current host authority does not grant mailbox use.
type standaloneRelayPolicy struct {
	qualifiedCapacity   *relayCapacitySnapshot // opt-in; never set by temporary room policy
	sessions            relaySessionLimits
	authorize           authorizeRelaySession
	directRoute         authorizeRelayDirectRoute
	broker              relayDeviceBroker
	embeddedBroker      bool // explicitly selected by a qualified launch owner
	volatileBroker      bool // restricted to a fresh temporary selfhost writer
	openEmbeddedPayload func(relaypolicy.FriendCodeScope) (standaloneRelayEmbeddedPayload, error)
	queue               relaypolicy.FriendRequestQueueLimits
	maxTTL              time.Duration
	maxInFlight         int
	friendRequest       *relayFriendRequestPolicy
	preaccept           *relaypolicy.OpaqueFriendLimits // signed operator selection; stock route remains closed
	f8V2LiveExchange    exchangeRelayV2BrokerStatus     // closed QA; exact Host P and retained F8 split
	signalPreKeys       *relaySignalPreKeyPolicy
	attachments         *standaloneRelayAttachmentPolicy
	checkpoint          *relayCheckpointWirePolicy
	directConsent       *standaloneRelayDirectConsentPolicy
	rosterPublication   *relayRosterPublicationPolicy
	ownRosterRead       bool
	enrollment          *relayEnrollmentHTTPPolicy
	operatorAccess      *relaypolicy.AdmissionPolicy
	invitePolicy        *relayInvitationPolicy
	pausedIngress       *relayIngressPausePolicy
	intakeControl       *relayIngressPausePolicy
	resourcePressure    *relayPressurePolicy
	trackGrantActivity  bool // selected only by a qualified embedded owner
	grantInactivity     *relayGrantInactivityPolicy
	// A managed owner retains an unflushed activity prefix across a Host
	// refresh. It cannot publish a replacement owner until that prefix has
	// been committed under a fresh Host observation.
	managedInactivityRecovery *relayManagedInactivityRecovery
	communityDisclosureProbe  *communityDisclosureGuardProbe
}

// The managed route is closed before its owner is released. If Host proof is
// temporarily unavailable, keep the old runtime only to commit observations
// already accepted by that owner. No HTTP handler or broker remains reachable.
type relayManagedInactivityRecovery struct {
	mu   sync.Mutex
	gate *relayAuthorityGate
}

var errRelayManagedInactivityRecoveryPending = errors.New("managed Relay accepted activity requires a fresh Host proof")

func (recovery *relayManagedInactivityRecovery) retain(gate *relayAuthorityGate) {
	recovery.mu.Lock()
	defer recovery.mu.Unlock()
	if recovery.gate == nil {
		recovery.gate = gate
	}
}

// A successful replay advances F when observations were pending. Force the
// driver to obtain a new Host command/proof before it creates another owner.
func (recovery *relayManagedInactivityRecovery) reconcile(ctx context.Context) error {
	recovery.mu.Lock()
	defer recovery.mu.Unlock()
	if recovery.gate == nil {
		return nil
	}
	if err := recovery.gate.pauseGrantInactivity(ctx); err != nil {
		return errors.Join(errRelayCapacityHostRefreshPending, errRelayManagedInactivityRecoveryPending, err)
	}
	recovery.gate.runtime.stop()
	recovery.gate = nil
	return errors.Join(errRelayCapacityHostRefreshPending, errRelayManagedInactivityRecoveryPending)
}

// V11 bounds the operator-selected lifetime of persistent Relay ciphertext.
// A shorter policy may be supplied by a qualified launch owner. The temporary
// selfhost owner has its own two-minute lifetime and remains subject to this cap.
const relayMaximumRetention = 30 * 24 * time.Hour

func (policy standaloneRelayPolicy) validRetention() bool {
	if policy.maxTTL < time.Millisecond || policy.maxTTL > relayMaximumRetention ||
		policy.maxTTL%time.Millisecond != 0 {
		return false
	}
	if policy.friendRequest != nil && (policy.friendRequest.maxTTL < time.Millisecond ||
		policy.friendRequest.maxTTL > relayMaximumRetention || policy.friendRequest.maxTTL%time.Millisecond != 0) {
		return false
	}
	if policy.attachments != nil && (policy.attachments.limits.MaxTTL < time.Millisecond ||
		policy.attachments.limits.MaxTTL > policy.maxTTL || policy.attachments.limits.MaxTTL%time.Millisecond != 0) {
		return false
	}
	return true
}

type standaloneRelayDirectConsentPolicy struct {
	limits                relayDirectConsentLimits
	maxOffers             int
	readReceiptCapability bool
	standbyCapability     bool
	fileGalleryCapability bool
	filePreviewCapability bool
	// A qualified owner can enable the complete sibling bootstrap together.
	sibling *relaySiblingConsentHTTPPolicy
	// Candidate rendezvous is a separate qualified protocol extension.
	candidate *relayCandidateConsentPolicy
}

// The durable issuer uses the same stored bilateral permissions that guard
// ordinary mailbox traffic. The qualified owner chooses this route authority
// by supplying directConsent and leaving the alternate directRoute unset.
func (policy standaloneRelayPolicy) consentMailboxPolicy() (*relayDirectConsentHTTPPolicy, error) {
	consent := policy.directConsent
	if consent == nil {
		return nil, nil
	}
	friend, signal := policy.friendRequest, policy.signalPreKeys
	_, cleanup := policy.broker.(relaypolicy.DeviceMailboxCleanupBroker)
	if policy.directRoute != nil || (!cleanup && !policy.embeddedBroker) || friend == nil || !friend.resolutions || friend.issuance == nil || signal == nil ||
		!consent.limits.valid(relayStartupMaxAuthorityRows) || consent.maxOffers < 1 || consent.maxOffers > relayStartupMaxAuthorityRows ||
		consent.limits.challengeTTL.Milliseconds() >= consent.limits.maxLease.Milliseconds() ||
		consent.limits.challengeTTL.Milliseconds() >= min(friend.maxTTL, relaypolicy.MaxFriendRequestLifetime).Milliseconds() ||
		friend.limits.MaxEnvelopeBytes <= 0 || friend.limits.MaxReservedBytes < friend.limits.MaxEnvelopeBytes || friend.limits.MaxReservations <= 0 ||
		friend.issuance.MaxStoredCodes <= 0 || friend.issuance.MaxUsesPerCode <= 0 || friend.issuance.MaxLifetime.Milliseconds() <= 0 ||
		signal.maxPerDevice <= 0 || signal.maxTotal < signal.maxPerDevice || signal.maxTotal > relayStartupMaxAuthorityRows {
		return nil, errRelayHostObservationDenied
	}
	mailbox := &relayDirectConsentHTTPPolicy{limits: consent.limits, maxOffers: consent.maxOffers}
	if (consent.readReceiptCapability || consent.standbyCapability || consent.fileGalleryCapability || consent.filePreviewCapability) && consent.sibling == nil ||
		consent.fileGalleryCapability && policy.attachments == nil || consent.filePreviewCapability && !consent.fileGalleryCapability {
		return nil, errRelayHostObservationDenied
	}
	if consent.sibling != nil {
		sibling := *consent.sibling
		mailbox.sibling = &sibling
		mailbox.signalIdentity = true
		mailbox.consentPreKey = true
		mailbox.consentReceipt = true
		mailbox.readReceiptCapability = consent.readReceiptCapability
		mailbox.standbyCapability = consent.standbyCapability
		mailbox.fileGalleryCapability = consent.fileGalleryCapability
		mailbox.filePreviewCapability = consent.filePreviewCapability
	}
	if consent.candidate != nil {
		candidate := *consent.candidate
		if consent.sibling == nil || !candidate.valid(relayStartupMaxAuthorityRows) {
			return nil, errRelayHostObservationDenied
		}
		mailbox.candidate = &candidate
	}
	return mailbox, nil
}

// A qualified launch owner opens the trusted generation store and keeps it
// alive until the Relay server has shut down and joined its requests.
type standaloneRelayAttachmentPolicy struct {
	files relayAttachmentStore
	// Open a runtime-owned store only once the exact Manager binding is verified.
	openFiles func(relaypolicy.FriendCodeScope) (relayAttachmentStore, func(), error)
	limits    relaypolicy.AttachmentLimits
}

type standaloneRelayEmbeddedPayload struct {
	brokerDir string
	files     relayAttachmentStore
	close     func()
}

type standaloneRelayHostTransport interface {
	observe(context.Context, relayHostObservationRequest) (relayHostObservationResponse, error)
	genesis(context.Context, relayHostObservationRequest) (relayHostObservationResponse, error)
	transition(context.Context, relayHostTransitionRequest) (relayHostObservationResponse, error)
}

// The permanent API 3 loader calls the configured owner with its live store.
// The owner independently verifies Manager before opening any Relay routes.
type standaloneRelayOwner func(context.Context, *membershipStore, string) (*relayMailboxHTTPHandler, func(), error)

// Qualified startup reports only its bounded local phase to the managed
// driver. The underlying error remains available to errors.Is without
// exposing Host frames, credentials or filesystem paths in lifecycle logs.
type qualifiedRelayStartupError struct {
	phase int
	cause error
}

func (failure *qualifiedRelayStartupError) Error() string {
	return fmt.Sprintf("qualified Relay startup phase %d: %v", failure.phase, failure.cause)
}

func (failure *qualifiedRelayStartupError) Unwrap() error { return failure.cause }

func standaloneRelaySharesWriter(store *membershipStore, relay *relayMailboxHTTPHandler) bool {
	if store == nil || store.db == nil || relay == nil {
		return false
	}
	gate := relay.mailbox.gate
	return gate != nil && gate.runtime != nil && gate.runtime.store != nil && gate.authority.db == store.db &&
		gate.runtime.store.db == store.db && gate.runtime.store.relayEffectFence() == store.relayEffectFence()
}

func prepareStandaloneRelayForOwner(ctx context.Context, store *membershipStore, roomDir string, owner standaloneRelayOwner) (*relayMailboxHTTPHandler, func(), error) {
	if store == nil || store.db == nil || !validHexID(store.protectedBinding, 64) || owner == nil {
		return nil, nil, errRelayHostObservationDenied
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	relay, release, err := owner(ctx, store, roomDir)
	if err != nil || release == nil || !standaloneRelaySharesWriter(store, relay) || ctx.Err() != nil {
		if release != nil {
			release()
		}
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, errRelayHostObservationDenied
	}
	return relay, release, nil
}

func prepareStandaloneRelay(ctx context.Context, store *membershipStore, binding relayHostBinding, genesis string,
	secret [32]byte, transport standaloneRelayHostTransport, policy standaloneRelayPolicy) (*relayMailboxHTTPHandler, func(), error) {
	return prepareStandaloneRelayWithStartup(ctx, ctx, store, binding, genesis, secret, transport, policy)
}

func prepareStandaloneRelayWithStartup(runtimeCtx, ctx context.Context, store *membershipStore, binding relayHostBinding, genesis string,
	secret [32]byte, transport standaloneRelayHostTransport, policy standaloneRelayPolicy) (_ *relayMailboxHTTPHandler, _ func(), resultErr error) {
	startupPhase := 0
	defer func() {
		// A qualified installed owner has several independent fail-closed
		// preconditions. Keep the public denial unchanged while making an
		// otherwise bare denial attributable to one bounded local phase.
		if policy.qualifiedCapacity != nil && resultErr != nil {
			resultErr = &qualifiedRelayStartupError{phase: startupPhase, cause: resultErr}
		}
	}()
	if policy.qualifiedCapacity != nil {
		capacity := policy.qualifiedCapacity
		if policy.volatileBroker || capacity.relayID != binding.RelayID || capacity.generation != binding.Generation ||
			capacity.maxProfiles <= 0 || capacity.maxConnections <= 0 || capacity.maxQueuedBytes <= 0 ||
			capacity.maxAttachmentBytes <= 0 || capacity.messageTTL <= 0 ||
			(policy.managedInactivityRecovery != nil && (!policy.trackGrantActivity || policy.grantInactivity == nil)) {
			return nil, nil, errRelayCapacityApplication
		}
	} else if policy.managedInactivityRecovery != nil {
		return nil, nil, errRelayCapacityApplication
	}
	if policy.f8V2LiveExchange != nil && (!relayF8IssuerQAQualified || !relayStockCommonCommunityNativeQualified ||
		policy.preaccept == nil || policy.qualifiedCapacity == nil || !policy.embeddedBroker || policy.volatileBroker) {
		return nil, nil, errRelayHostObservationDenied
	}
	if transport == nil || !policy.validRetention() || policy.maxInFlight <= 0 ||
		policy.queue.MaxEnvelopeBytes <= 0 || policy.queue.MaxReservedBytes <= 0 || policy.queue.MaxReservations <= 0 {
		return nil, nil, errRelayHostObservationDenied
	}
	if policy.volatileBroker && (store == nil || store.temporaryRelayActivation == nil || !policy.embeddedBroker ||
		policy.checkpoint != nil || policy.attachments != nil || policy.resourcePressure != nil ||
		policy.operatorAccess != nil || policy.invitePolicy != nil || policy.trackGrantActivity) {
		return nil, nil, errRelayHostObservationDenied
	}
	if policy.intakeControl != nil && (policy.pausedIngress != nil || !policy.embeddedBroker) {
		return nil, nil, errRelayHostObservationDenied
	}
	for _, option := range []**relayIngressPausePolicy{&policy.pausedIngress, &policy.intakeControl} {
		if *option == nil {
			continue
		}
		pause := **option
		if pause.maxResponseBytes <= 0 || pause.maxResponseBytes > min(policy.queue.MaxEnvelopeBytes, relayMailboxCiphertextLimit) {
			return nil, nil, errRelayHostObservationDenied
		}
		*option = &pause
	}
	if policy.resourcePressure != nil {
		pressure := *policy.resourcePressure
		if !pressure.valid() {
			return nil, nil, errRelayHostObservationDenied
		}
		policy.resourcePressure = &pressure
	}
	if policy.embeddedBroker {
		if policy.broker != nil || policy.openEmbeddedPayload == nil || policy.queue.DeviceBrokerBudget == nil ||
			(policy.checkpoint != nil && policy.attachments == nil) ||
			(policy.attachments != nil && (policy.attachments.files != nil || policy.attachments.openFiles != nil)) {
			return nil, nil, errRelayHostObservationDenied
		}
		budget := *policy.queue.DeviceBrokerBudget
		policy.queue.DeviceBrokerBudget = &budget
		if policy.friendRequest != nil {
			friend := *policy.friendRequest
			policy.friendRequest = &friend
		}
		// Resolve the generation stream on this local policy copy. The mailbox
		// and the embedded broker must enforce the same pinned stream identity.
		resolved, _, err := relayBrokerBudgetPlan(relaypolicy.FriendCodeScope{
			RelayID: binding.RelayID, GenerationID: binding.Generation}, policy)
		if err != nil {
			return nil, nil, err
		}
		*policy.queue.DeviceBrokerBudget = resolved
	} else if policy.broker == nil || policy.openEmbeddedPayload != nil || policy.trackGrantActivity {
		return nil, nil, errRelayHostObservationDenied
	}
	startupPhase = 1
	if policy.grantInactivity != nil {
		inactivity := *policy.grantInactivity
		if !policy.trackGrantActivity || inactivity.retirementAge() == 0 || inactivity.drain > policy.maxTTL {
			return nil, nil, errRelayHostObservationDenied
		}
		policy.grantInactivity = &inactivity
	}
	if policy.rosterPublication != nil && !policy.rosterPublication.valid(relayStartupMaxAuthorityRows) {
		return nil, nil, errRelayHostObservationDenied
	}
	if policy.enrollment != nil {
		enrollment := *policy.enrollment
		if !enrollment.valid(relayStartupMaxAuthorityRows) {
			return nil, nil, errRelayHostObservationDenied
		}
		policy.enrollment = &enrollment
	}
	if policy.operatorAccess != nil {
		operatorAccess := *policy.operatorAccess
		limits := operatorAccess.Grants
		if limits.ActivePerProfile <= 0 || limits.ActivePerIssuer <= 0 || limits.StoredRecords < 2 ||
			limits.StoredRecords > relayStartupMaxAuthorityRows || limits.MaxLifetime.Milliseconds() <= 0 ||
			operatorAccess.Capacity.TotalProfiles <= 0 ||
			operatorAccess.Capacity.CheckAdmission(relaypolicy.Occupancy{}, relaypolicy.NoAccess, relaypolicy.NoAccess) != nil {
			return nil, nil, errRelayHostObservationDenied
		}
		policy.operatorAccess = &operatorAccess
	}
	if policy.invitePolicy != nil {
		invitePolicy := *policy.invitePolicy
		if policy.operatorAccess == nil || !invitePolicy.valid(relayStartupMaxAuthorityRows) {
			return nil, nil, errRelayHostObservationDenied
		}
		policy.invitePolicy = &invitePolicy
	}
	consent, err := policy.consentMailboxPolicy()
	if err != nil {
		return nil, nil, fmt.Errorf("validate Relay consent policy: %w", err)
	}
	directRoute := policy.directRoute
	if consent != nil {
		directRoute = authorizeConsentManagedRelayDirectRouteForStore(consent.limits.policy, store)
	}
	if directRoute == nil {
		return nil, nil, errRelayHostObservationDenied
	}
	startupPhase = 2
	sessions, err := newManagedRelaySessionRuntime(store, binding, policy.sessions, time.Now, policy.authorize)
	if err != nil {
		return nil, nil, err
	}
	if policy.qualifiedCapacity != nil {
		sessions.maxCombinedConnections = policy.qualifiedCapacity.maxConnections
	}
	var closePayload func()
	stopPressure := func() {}
	stopResources := func() {
		stopPressure()
		if closePayload != nil {
			closePayload()
		}
	}
	stop := func() {
		sessions.stop()
		stopResources()
	}
	ready := false
	defer func() {
		if !ready {
			stop()
		}
	}()
	startupAuthority, err := selectStartupRelayAuthority(ctx, store, binding)
	if err != nil {
		return nil, nil, err
	}
	gate := &relayAuthorityGate{
		authority: startupAuthority, runtime: sessions, project: binding.Project,
		secret: secret, clock: time.Now, observe: transport.observe, transition: transport.transition, pausedIngress: policy.pausedIngress,
		intakeControl: policy.intakeControl, operatorAccess: policy.operatorAccess, invitePolicy: policy.invitePolicy,
		operatorDenials: &relayOperatorDenialLimiter{},
	}
	mailbox := relayDeviceMailbox{
		gate: gate, broker: policy.broker, limits: policy.queue, maxTTL: policy.maxTTL, authorize: directRoute,
		friendRequests: policy.friendRequest, signalPreKeys: policy.signalPreKeys, directConsent: consent,
		qualifiedCapacity: policy.qualifiedCapacity,
	}
	mailbox.communityDisclosureProbe = policy.communityDisclosureProbe
	if policy.enrollment != nil {
		mailbox.admissionCapacity = &policy.enrollment.admission.Capacity
	}
	if consent != nil && consent.sibling != nil &&
		(!mailbox.siblingConsentHTTPEnabled() || !mailbox.consentSignalIdentityHTTPEnabled() ||
			!mailbox.consentPreKeyHTTPEnabled() || !mailbox.consentReceiptHTTPEnabled()) {
		return nil, nil, errRelayHostObservationDenied
	}
	v3, err := qualifyRelayDenyPolicyStartup(ctx, gate, transport, genesis)
	if err != nil {
		return nil, nil, fmt.Errorf("verify Relay deny policy: %w", err)
	}
	if !v3 {
		if err := verifyOrInitializeRelayStartup(ctx, store, binding, genesis, secret,
			time.Now, transport.observe, transport.genesis); err != nil {
			return nil, nil, fmt.Errorf("verify Relay Host authority: %w", err)
		}
	}
	if err := gate.loadRelayIntakeMode(ctx); err != nil {
		return nil, nil, fmt.Errorf("verify Relay intake mode: %w", err)
	}
	if err := gate.ensureRelayProfileBanSchema(ctx); err != nil {
		return nil, nil, fmt.Errorf("open Relay profile ban ledger: %w", err)
	}
	if policy.trackGrantActivity {
		if err := gate.ensureGrantActivitySchema(ctx); err != nil {
			return nil, nil, fmt.Errorf("open Relay grant activity ledger: %w", err)
		}
		gate.grantActivity = &relayGrantActivityBuffer{limit: gate.authority.maxRows,
			pending: make(map[relayGrantActivityKey]relaypolicy.GrantActivity)}
	}
	if policy.qualifiedCapacity != nil {
		reused, err := gate.reuseOpenGrantInactivity(ctx, policy.grantInactivity)
		if err != nil || !reused {
			return nil, nil, fmt.Errorf("reuse closed Relay inactivity coverage: %w", errors.Join(errRelayHostObservationDenied, err))
		}
	} else if err := gate.openGrantInactivity(ctx, policy.grantInactivity); err != nil {
		return nil, nil, fmt.Errorf("open Relay inactivity coverage: %w", err)
	}
	startupPhase = 3
	if consent != nil && consent.sibling != nil {
		if err := gate.withCurrent(ctx, requireStandaloneSiblingBootstrapSchema); err != nil {
			return nil, nil, err
		}
	}
	if consent != nil && consent.readReceiptCapability {
		if err := gate.withCurrent(ctx, requireRelayReadReceiptCapabilitySchema); err != nil {
			return nil, nil, err
		}
	}
	if consent != nil && consent.standbyCapability {
		if err := gate.withCurrent(ctx, ensureRelayStandbyCapabilitySchema); err != nil {
			return nil, nil, err
		}
	}
	startupPhase = 4
	if policy.rosterPublication != nil {
		mailbox.rosterPublisher = &relayRosterPublisher{gate: gate, policy: *policy.rosterPublication}
	}
	mailbox.ownRosterRead = policy.ownRosterRead
	var embeddedFiles relayAttachmentStore
	var brokerPath string
	if policy.embeddedBroker {
		broker, payload, err := prepareStandaloneEmbeddedBroker(ctx, gate, policy)
		if err != nil {
			return nil, nil, fmt.Errorf("open embedded Relay broker: %w", err)
		}
		mailbox.broker = broker
		if policy.f8V2LiveExchange != nil {
			mailbox.opaqueFriendLimits, err = qualifiedF8QAOpaqueLimits(policy.preaccept)
			if err != nil || !broker.V2Ready() || !mailbox.qualifiedOpaqueFriendCapacityBase() {
				broker.Close()
				payload.close()
				return nil, nil, errRelayHostObservationDenied
			}
		}
		embeddedFiles = payload.files
		brokerPath = payload.brokerDir
		closePayload = func() {
			broker.Close()
			payload.close()
		}
	}
	startupPhase = 5
	if policy.attachments != nil {
		files := policy.attachments.files
		if policy.embeddedBroker {
			files = embeddedFiles
		} else if open := policy.attachments.openFiles; open != nil {
			files, closePayload, err = open(gate.authority.scope)
			if err != nil {
				return nil, nil, err
			}
		}
		mailbox.attachments, err = newRelayAttachmentMailbox(gate, files, directRoute, policy.attachments.limits)
		if err != nil {
			return nil, nil, fmt.Errorf("open Relay attachment storage: %w", err)
		}
		mailbox.attachments.qualifiedCapacity = policy.qualifiedCapacity
	}
	startupPhase = 6
	if consent != nil && consent.filePreviewCapability && !mailbox.filePreviewCapabilityHTTPEnabled() {
		return nil, nil, errRelayHostObservationDenied
	}
	if consent != nil && consent.fileGalleryCapability {
		if !mailbox.fileGalleryCapabilityHTTPEnabled() {
			return nil, nil, errRelayHostObservationDenied
		}
		if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
			if err := ensureRelayFileGalleryCapabilitySchema(ctx, tx, gate.authority.scope); err != nil {
				return err
			}
			if consent.filePreviewCapability {
				return ensureRelayFilePreviewCapabilitySchema(ctx, tx, gate.authority.scope)
			}
			return nil
		}); err != nil {
			return nil, nil, err
		}
	}
	startupPhase = 7
	if pressure := policy.resourcePressure; pressure != nil && pressure.sample == nil {
		var databasePath string
		err := store.db.QueryRowContext(ctx, `SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&databasePath)
		if err != nil || !filepath.IsAbs(databasePath) {
			return nil, nil, errRelayHostObservationDenied
		}
		paths := []string{filepath.Dir(databasePath)}
		if brokerPath != "" && brokerPath != paths[0] {
			paths = append(paths, brokerPath)
		}
		var attachmentFree func() (uint64, error)
		if mailbox.attachments != nil {
			pressureSource, ok := mailbox.attachments.files.(relayAttachmentPressureSource)
			if !ok {
				return nil, nil, errRelayHostObservationDenied
			}
			attachmentFree, err = pressureSource.attachmentPressureProbe()
			if err != nil {
				return nil, nil, err
			}
		}
		pressure.sample, err = newRelayLocalPressureSampler(paths, attachmentFree)
		if err != nil {
			return nil, nil, err
		}
	}
	if policy.embeddedBroker {
		gate.operations = newRelayOperations(gate.clock())
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	gate.resourcePressure, stopPressure = startRelayPressureMonitor(runtimeCtx, policy.resourcePressure, gate.recordOperation)
	stopCheckpoint, err := startStandaloneRelayCheckpoint(runtimeCtx, mailbox, policy.checkpoint)
	if err != nil {
		return nil, nil, err
	}
	gate.recordOperation(relayOperationStarted, 1)
	stopRuntimeStatus := startStandaloneRelayRuntimeStatus(runtimeCtx, mailbox, policy.checkpoint)
	activityInterval := time.Duration(0)
	if policy.qualifiedCapacity != nil {
		activityInterval = relayManagedActivityFlushInterval
	}
	stopMaintenance := startStandaloneRelayMaintenance(runtimeCtx, mailbox, relayMaintenanceInterval, activityInterval)
	handler := newRelayMailboxHTTPHandler(mailbox, policy.maxInFlight).(*relayMailboxHTTPHandler)
	handler.enrollment = policy.enrollment
	// This separate gate stays closed until the installed two-client typing
	// qualification passes on the exact Server and Client bytes. A signed Host
	// plan alone is not evidence that Signal session isolation is qualified.
	if relayStockTypingNativeQualified && policy.qualifiedCapacity != nil &&
		policy.qualifiedCapacity.typingEnabled {
		if attachQualifiedRelayTypingHTTP(handler, *policy.qualifiedCapacity, policy.maxInFlight) != nil {
			return nil, nil, errRelayCapacityApplication
		}
	}
	ready = true
	return handler, func() {
		stopRuntimeStatus()
		stopCheckpoint()
		stopMaintenance()
		if gate.grantInactivity != nil {
			closing, finish := context.WithTimeout(context.WithoutCancel(runtimeCtx), relayMaintenanceTimeout)
			if policy.managedInactivityRecovery != nil {
				if err := gate.pauseGrantInactivity(closing); err != nil {
					// The HTTP route is already drained. Keep the closed runtime
					// and its exact pending prefix until Host proof returns.
					policy.managedInactivityRecovery.retain(gate)
					log.Printf("DM Relay managed inactivity coverage pause failed: %v", err)
					finish()
					stopResources()
					return
				}
			} else if err := gate.closeGrantInactivity(closing); err != nil {
				log.Printf("DM Relay clean inactivity coverage close failed: %v", err)
			}
			finish()
		}
		stop()
	}, nil
}

// The Linux launcher uses the same fail-closed selector tested on every build.
func selectedF8LiveBrokerExchange(protocol int, limits *relaypolicy.OpaqueFriendLimits,
	exchange exchangeRelayV2BrokerStatus) exchangeRelayV2BrokerStatus {
	if protocol != 8 || limits == nil || exchange == nil ||
		!relayF8IssuerQAQualified || !relayStockCommonCommunityNativeQualified {
		return nil
	}
	return exchange
}

// The signed P ceilings already cover this QA holder path. Its local
// per-request bound is derived only after proving room for the largest
// 17-holder lease; older signed P formats and ordinary builds stay closed.
func qualifiedF8QAOpaqueLimits(selected *relaypolicy.OpaqueFriendLimits) (*relaypolicy.OpaqueFriendLimits, error) {
	const slots, eventsPerSlot = int64(37), int64(16)
	if !relayF8IssuerQAQualified || !relayStockCommonCommunityNativeQualified || selected == nil ||
		selected.MaxCapabilities < slots || selected.MaxRetainedEvents < slots*eventsPerSlot ||
		selected.MaxEventsPerCapability < eventsPerSlot || selected.MaxEnvelopeBytes <= 0 ||
		selected.MaxReservedBytes/selected.MaxEnvelopeBytes/eventsPerSlot < slots {
		return nil, errRelayHostObservationDenied
	}
	copy := *selected
	copy.MaxCapabilitiesPerRequest = slots
	return &copy, nil
}

// Resolve the exact stream and both broker budgets without changing the launch
// policy. Managed owner composition and broker opening use the same plan.
func relayBrokerBudgetPlan(scope relaypolicy.FriendCodeScope,
	policy standaloneRelayPolicy) (relaypolicy.DeviceMailboxBrokerBudget, *relaypolicy.FirstContactBrokerBudget, error) {
	var budget relaypolicy.DeviceMailboxBrokerBudget
	if policy.queue.DeviceBrokerBudget == nil {
		return budget, nil, errRelayHostObservationDenied
	}
	budget = *policy.queue.DeviceBrokerBudget
	name, err := relaypolicy.DeviceMailboxBrokerStreamID(scope)
	if err != nil || budget.StreamID != "" && budget.StreamID != name {
		return relaypolicy.DeviceMailboxBrokerBudget{}, nil, errRelayHostObservationDenied
	}
	budget.StreamID = name
	if budget.MaxRecords <= 0 || budget.MaxBytes < relayBrokerMinMarkerCharge ||
		budget.PayloadOverheadBytes < relayBrokerMinPayloadCharge ||
		budget.MarkerBytes < relayBrokerMinMarkerCharge || budget.MarkerBytes > budget.MaxBytes ||
		policy.queue.MaxEnvelopeBytes <= 0 || policy.queue.MaxEnvelopeBytes > relayBrokerEnvelopeCeiling ||
		policy.queue.MaxEnvelopeBytes > budget.MaxBytes-budget.PayloadOverheadBytes {
		return relaypolicy.DeviceMailboxBrokerBudget{}, nil, errRelayHostObservationDenied
	}
	var firstContact *relaypolicy.FirstContactBrokerBudget
	if friend := policy.friendRequest; friend != nil {
		firstContact = &relaypolicy.FirstContactBrokerBudget{MaxEnvelopeBytes: friend.limits.MaxEnvelopeBytes,
			MaxReservedBytes: friend.limits.MaxReservedBytes, MaxReservations: friend.limits.MaxReservations,
			MaxRetainedReservations: friend.limits.MaxRetainedReservations, Resolutions: friend.resolutions}
		if _, _, err := firstContact.Capacity(budget.PayloadOverheadBytes, budget.MarkerBytes); err != nil {
			return relaypolicy.DeviceMailboxBrokerBudget{}, nil, errRelayHostObservationDenied
		}
	}
	return budget, firstContact, nil
}

func prepareStandaloneEmbeddedBroker(ctx context.Context, gate *relayAuthorityGate,
	policy standaloneRelayPolicy) (*embeddedRelayBroker, standaloneRelayEmbeddedPayload, error) {
	var empty standaloneRelayEmbeddedPayload
	if gate == nil {
		return nil, empty, errRelayHostObservationDenied
	}
	scope := gate.authority.scope
	budget, firstContact, err := relayBrokerBudgetPlan(scope, policy)
	if err != nil {
		return nil, empty, err
	}
	var pinned bool
	inspect := func(ctx context.Context, tx *sql.Tx) error {
		var err error
		pinned, err = relaypolicy.InspectDeviceMailboxBrokerBudget(ctx, tx, scope, budget)
		if err != nil || firstContact == nil {
			return err
		}
		firstPinned, err := relaypolicy.InspectFirstContactBrokerBudget(ctx, tx, scope, *firstContact)
		if err == nil && firstPinned != pinned {
			return errRelayHostObservationDenied
		}
		return err
	}
	if err := gate.withCurrent(ctx, inspect); err != nil {
		return nil, empty, fmt.Errorf("inspect pinned Relay broker budgets: %w", err)
	}
	if err := relayCapacityPinnedBrokerRequired(policy, pinned); err != nil {
		return nil, empty, err
	}
	payload, err := policy.openEmbeddedPayload(scope)
	if err != nil || payload.close == nil {
		if payload.close != nil {
			payload.close()
		}
		if err == nil {
			err = errRelayHostObservationDenied
		}
		return nil, empty, err
	}
	var broker *embeddedRelayBroker
	var f8Head relayHostAuthorityHead
	var f8Approved relaypolicy.DeviceMailboxBudgetSplitApproval
	var f8Envelope int64
	var f8First relaypolicy.FirstContactBrokerBudget
	if policy.f8V2LiveExchange != nil {
		if !pinned || gate.authority.protocol != 8 || gate.runtime == nil || gate.runtime.store == nil ||
			gate.runtime.store.db != gate.authority.db || gate.runtime.authorityUncertain {
			payload.close()
			return nil, empty, errRelayV2BrokerStatus
		}
		err = gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
			f8Head, err = gate.authority.current(ctx, tx)
			return err
		})
		if err == nil {
			f8Approved, f8Envelope, err = queryRelayV2BudgetLivePolicyV8(ctx,
				gate.runtime.hostBinding(gate.project), f8Head, scope, gate.secret,
				policy.f8V2LiveExchange, gate.clock)
		}
		if err == nil {
			f8First, err = verifyStoppedRelayBrokerVerifySQL(ctx, gate.authority.db,
				scope, f8Head, f8Approved, 8)
		}
		if err != nil || f8Approved.PreviousV1 != budget || f8Envelope != policy.queue.MaxEnvelopeBytes ||
			policy.preaccept.MaxReservedBytes > f8Approved.V2.MaxBytes ||
			firstContact == nil || f8First != *firstContact {
			payload.close()
			return nil, empty, errRelayV2BrokerStatus
		}
	}
	if policy.volatileBroker {
		if pinned {
			payload.close()
			return nil, empty, errRelayHostObservationDenied
		}
		broker, err = openTemporaryEmbeddedRelayBroker(ctx, payload.brokerDir, scope, budget, policy.queue.MaxEnvelopeBytes, firstContact)
	} else if policy.f8V2LiveExchange != nil {
		broker, err = openEmbeddedRelayBrokerForOwnerV2(ctx, payload.brokerDir, scope,
			f8Approved.PreviousV1, f8Approved.V2, f8Envelope, &f8First, false, false)
	} else {
		broker, err = openEmbeddedRelayBrokerForOwner(ctx, payload.brokerDir, scope, budget, policy.queue.MaxEnvelopeBytes, firstContact, !pinned)
	}
	if err != nil {
		payload.close()
		return nil, empty, err
	}
	if pinned {
		err = gate.withCurrent(ctx, inspect)
		if err == nil && !pinned {
			err = errRelayHostObservationDenied
		}
		if err == nil && policy.f8V2LiveExchange != nil {
			err = gate.confirmRelayV2LiveBrokerStatusV8(ctx, f8Head, broker, policy.f8V2LiveExchange)
		}
	} else {
		var operation string
		if operation, err = randomHex(32); err == nil {
			_, err = gate.change(ctx, operation, func(ctx context.Context, tx *sql.Tx) error {
				if firstContact != nil {
					if err := relaypolicy.ProvisionFirstContactBrokerBudget(ctx, tx, scope, *firstContact); err != nil {
						return err
					}
				}
				return relaypolicy.ProvisionDeviceMailboxBrokerBudget(ctx, tx, scope, budget)
			})
		}
	}
	if err != nil {
		broker.Close()
		payload.close()
		return nil, empty, fmt.Errorf("persist Relay broker budgets: %w", err)
	}
	return broker, payload, nil
}

// bootstrapInstalledRelayBrokerBudgets is the closed-only first-generation
// step. It opens an empty generation stream, commits both immutable physical
// budgets through the current Host v3 F transition, then releases every
// resource without publishing a Relay handler or issuing a user session.
// The caller still has to qualify capacity S/C before starting the owner.
func bootstrapInstalledRelayBrokerBudgets(ctx context.Context, store *membershipStore,
	binding relayHostBinding, secret [32]byte, transport standaloneRelayHostTransport,
	policy standaloneRelayPolicy) error {
	if store == nil || store.db == nil || !binding.valid() || secret == [32]byte{} ||
		transport == nil || !policy.embeddedBroker || policy.volatileBroker ||
		policy.qualifiedCapacity != nil || policy.openEmbeddedPayload == nil ||
		policy.queue.DeviceBrokerBudget == nil || policy.friendRequest == nil {
		return errRelayHostObservationDenied
	}
	sessions, err := newManagedRelaySessionRuntime(store, binding, policy.sessions, time.Now,
		func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope,
			relaySessionClaim, relayRequestScope, time.Time) (relaySessionAuthority, error) {
			return relaySessionAuthority{}, errRelaySessionDenied
		})
	if err != nil {
		return errRelayHostObservationDenied
	}
	defer sessions.stop()
	startupAuthority, err := selectStartupRelayAuthority(ctx, store, binding)
	if err != nil {
		return err
	}
	gate := &relayAuthorityGate{authority: startupAuthority, runtime: sessions,
		project: binding.Project, secret: secret, clock: time.Now,
		observe: transport.observe, transition: transport.transition,
		operatorDenials: &relayOperatorDenialLimiter{}}
	v3, err := qualifyRelayDenyPolicyStartup(ctx, gate, transport, "")
	if err != nil || !v3 {
		return errRelayHostObservationDenied
	}
	// This bootstrap may run again on a later Server process. Once S/C exists,
	// it may only inspect the immutable budgets; even a missing broker cannot
	// authorize another F write under the old capacity policy.
	var existingPolicy bool
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		present, err := relayResetTableExists(ctx, tx, "relay_capacity_projection")
		if err != nil || !present {
			return err
		}
		_, existingPolicy, err = readRelayCapacityProjectionTx(ctx, tx)
		return err
	}); err != nil {
		return err
	}
	budget, firstContact, err := relayBrokerBudgetPlan(gate.authority.scope, policy)
	if err != nil || firstContact == nil {
		return errRelayHostObservationDenied
	}
	var pinned bool
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		devicePinned, err := relaypolicy.InspectDeviceMailboxBrokerBudget(ctx, tx, gate.authority.scope, budget)
		if err != nil {
			return err
		}
		firstPinned, err := relaypolicy.InspectFirstContactBrokerBudget(ctx, tx, gate.authority.scope, *firstContact)
		if err != nil || firstPinned != devicePinned {
			return errRelayHostObservationDenied
		}
		pinned = devicePinned
		return nil
	}); err != nil {
		return err
	}
	if pinned {
		if existingPolicy || !policy.trackGrantActivity || policy.grantInactivity == nil {
			return nil
		}
		if err := gate.ensureGrantActivitySchema(ctx); err != nil {
			return err
		}
		gate.grantActivity = &relayGrantActivityBuffer{limit: gate.authority.maxRows,
			pending: make(map[relayGrantActivityKey]relaypolicy.GrantActivity)}
		reused, err := gate.reuseOpenGrantInactivity(ctx, policy.grantInactivity)
		if err != nil || !reused {
			return errors.Join(errRelayHostObservationDenied, err)
		}
		return nil
	}
	if existingPolicy {
		return errRelayHostObservationDenied
	}
	broker, payload, err := prepareStandaloneEmbeddedBroker(ctx, gate, policy)
	if err != nil {
		return err
	}
	defer payload.close()
	broker.Close()
	// The first operator policy can observe PINNED budgets only after this
	// function returns. Establish the exact-runtime inactivity marker while
	// the Relay is still closed, so its Host F transition is included in P.
	// An already pinned budget cannot establish a new runtime marker: Host P
	// may have committed even if the corresponding local S/C is still empty.
	if policy.trackGrantActivity && policy.grantInactivity != nil {
		var populated bool
		if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
			present, err := relayResetTableExists(ctx, tx, "relay_capacity_projection")
			if err != nil || !present {
				return err
			}
			_, populated, err = readRelayCapacityProjectionTx(ctx, tx)
			return err
		}); err != nil {
			return err
		}
		if !populated {
			if err := gate.ensureGrantActivitySchema(ctx); err != nil {
				return err
			}
			gate.grantActivity = &relayGrantActivityBuffer{limit: gate.authority.maxRows,
				pending: make(map[relayGrantActivityKey]relaypolicy.GrantActivity)}
			reused, err := gate.reuseOpenGrantInactivity(ctx, policy.grantInactivity)
			if err != nil {
				return err
			}
			if !reused {
				if err := gate.openGrantInactivity(ctx, policy.grantInactivity); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func requireStandaloneSiblingBootstrapSchema(ctx context.Context, tx *sql.Tx) error {
	for _, table := range [...]string{relaySignalIdentityTable, relaypolicy.SignalPreKeyPublicationTable, relaypolicy.SignalPreKeyClaimTable,
		relaypolicy.ConsentSignalPreKeyClaimTable, relaypolicy.ConsentSignalReceiptTable} {
		present, err := relayStrictRouteTablePresent(ctx, tx, table)
		if err != nil {
			return err
		}
		if !present {
			return errRelayHostObservationDenied
		}
	}
	return nil
}
