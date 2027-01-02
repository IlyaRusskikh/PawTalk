package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

var errRelayDirectRouteDenied = errors.New("direct Relay route denied")

// The policy resolves an explicit current route for this exact sender and
// addressed recipient. An active grant alone does not authorize arbitrary
// peers. The result is checked with live grants and signed device rosters
// in the same writer snapshot.
type authorizeRelayDirectRoute func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope,
	relaypolicy.DeviceEnvelopeAddress, time.Time) (relayDirectRouteWindow, error)

type relayDirectRouteWindow struct {
	SenderGrantID    string
	RecipientGrantID string
	ExpiresAt        time.Time
	Revision         int64
	RequireRevision  bool
}

type relayDeviceBroker interface {
	relaypolicy.FriendRequestBroker
	relaypolicy.FriendRequestBrokerReader
}

type relayDeviceMailbox struct {
	communityDisclosureProbe         *communityDisclosureGuardProbe
	gate                             *relayAuthorityGate
	qualifiedCapacity                *relayCapacitySnapshot
	broker                           relayDeviceBroker
	limits                           relaypolicy.FriendRequestQueueLimits
	admissionCapacity                *relaypolicy.Capacity // qualified limits for admission, nil when enrollment is unavailable
	maxTTL                           time.Duration         // trusted operator policy
	authorize                        authorizeRelayDirectRoute
	friendRequests                   *relayFriendRequestPolicy
	signalPreKeys                    *relaySignalPreKeyPolicy
	attachments                      *relayAttachmentMailbox
	directConsent                    *relayDirectConsentHTTPPolicy
	closureControlCapacity           int // explicit operator quota; zero disables the stock lane
	rosterPublisher                  *relayRosterPublisher
	commonCommunityWitness           func(context.Context) (relayCommunityPolicyFloor, error)
	commonCommunityHostObserve       func(context.Context, relayCommunityAuthorityHead, string, string, int64) (relayCommunityClientAttestation, error)
	commonCommunityHostKey           ed25519.PublicKey // pinned independently; nil keeps public proof closed
	friendDecisionHostObserve        func(context.Context, relayHostAuthorityHead, string, string, string, string) (relayFriendDecisionHostAttestation, error)
	friendDecisionV7LeaseQuery       func(context.Context, relayHostAuthorityHead, string, string, string, json.RawMessage, string, string, string) (relayFriendDecisionV7HolderLease, error)
	friendDecisionV7BrokerExchange   exchangeRelayV2BrokerStatus  // private F8 live physical sample, nil by default
	friendEventFenceHostExchange     exchangeFriendEventFenceHost // nil until the exact pinned Host transport attaches
	friendDecisionHostKey            ed25519.PublicKey
	friendDecisionHostScope          relayCommunityAuthorityScope
	friendDecisionV7Qualified        bool                            // default false until the full Host/Client F7 route is accepted
	friendEventFenceOutcomeQualified bool                            // separate terminal-result gate, default false
	opaqueFriendLimits               *relaypolicy.OpaqueFriendLimits // nil until Host v4 and receipt path qualify
	ownRosterRead                    bool
	ownDeviceRevision                int64  // set only on the per-operation own-device mailbox view
	ownDeviceSender                  string // exact sender for own-device receive/discovery
	ownDeviceContent                 bool   // distinct transport purpose; never inferred from ciphertext
}

type relayDeviceSubmission struct {
	RecipientID, RecipientDeviceID string
	EnvelopeID                     string
	ExpiresAt                      time.Time
	Ciphertext                     []byte
	AttachmentIDs                  [][32]byte
	RouteRevision                  int64 // Zero when an ordinary legacy request omits its expected route revision.
}

func directRouteRosterDeadline(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
	address relaypolicy.DeviceEnvelopeAddress, now time.Time) (time.Time, error) {
	var rosterExpiry time.Time
	for _, identity := range [][2]string{
		{address.SenderID, address.SenderDeviceID},
		{address.RecipientID, address.RecipientDeviceID},
	} {
		roster, err := loadRelayRoster(ctx, tx, scope, identity[0])
		if err != nil || roster.quarantined || roster.proof.Record.ExpiresMS <= now.UnixMilli() {
			return time.Time{}, errRelayDirectRouteDenied
		}
		found := false
		for _, entry := range roster.proof.Record.Devices {
			if entry.DeviceID == identity[1] {
				found = true
				break
			}
		}
		if !found {
			return time.Time{}, errRelayDirectRouteDenied
		}
		expires := time.UnixMilli(roster.proof.Record.ExpiresMS)
		if rosterExpiry.IsZero() || expires.Before(rosterExpiry) {
			rosterExpiry = expires
		}
	}
	return rosterExpiry, nil
}

func (mailbox relayDeviceMailbox) checkRoute(ctx context.Context, tx *sql.Tx, address relaypolicy.DeviceEnvelopeAddress,
	now time.Time) (relayDirectRouteWindow, error) {
	scope := mailbox.gate.authority.scope
	if mailbox.ownDeviceRevision != 0 {
		if _, own := ownDeviceWireEnvelopeID(address.EnvelopeID); !own || address.SenderID != address.RecipientID ||
			address.SenderDeviceID == address.RecipientDeviceID ||
			(mailbox.ownDeviceSender != "" && mailbox.ownDeviceSender != address.SenderDeviceID) {
			return relayDirectRouteWindow{}, errRelayDirectRouteDenied
		}
		return mailbox.ownDeviceRoute(ctx, tx, scope, address, now)
	}
	if strings.HasPrefix(address.EnvelopeID, relayOwnDeviceEnvelopePrefix) {
		return relayDirectRouteWindow{}, errRelayDirectRouteDenied
	}
	rosterExpiry, err := directRouteRosterDeadline(ctx, tx, scope, address, now)
	if err != nil {
		return relayDirectRouteWindow{}, err
	}
	window, err := mailbox.authorize(ctx, tx, scope, address, now)
	if err != nil || window.SenderGrantID == "" || window.RecipientGrantID == "" ||
		window.Revision < 1 || !window.ExpiresAt.After(now) {
		return relayDirectRouteWindow{}, errRelayDirectRouteDenied
	}
	if rosterExpiry.Before(window.ExpiresAt) {
		window.ExpiresAt = rosterExpiry
	}
	return window, nil
}

// submit commits metadata before an opaque packet can reach the broker.
// The authenticated connection provides the sender identity. The gate holds
// the same room fence used by grant/device revocation through broker I/O.
func (mailbox relayDeviceMailbox) submit(ctx context.Context, binding [32]byte, credential string, input relayDeviceSubmission) (uint64, error) {
	if binding == [32]byte{} || mailbox.gate == nil || mailbox.broker == nil || mailbox.authorize == nil || mailbox.maxTTL <= 0 {
		return 0, errRelayDirectRouteDenied
	}
	wireID := strings.TrimPrefix(input.EnvelopeID, relayOwnDeviceEnvelopePrefix)
	if strings.HasPrefix(wireID, relaypolicy.DeviceEnvelopeV2Prefix) {
		if _, v2 := relaypolicy.ParseDeviceEnvelopeV2ID(wireID); !v2 {
			return 0, relaypolicy.ErrDeviceEnvelopeUnavailable
		}
		ready, ok := mailbox.broker.(interface{ V2Ready() bool })
		if !ok || !ready.V2Ready() || mailbox.limits.DeviceBrokerV2Budget == nil ||
			len(mailbox.limits.DeviceBrokerV2DecisionDigest) != 64 {
			return 0, relaypolicy.ErrDeviceEnvelopeUnavailable
		}
	}
	if input.RouteRevision < 0 || input.RouteRevision > relayHostSafeInteger ||
		(input.RouteRevision != 0 && len(input.AttachmentIDs) > 0) {
		return 0, errRelayDirectRouteDenied
	}
	if len(input.AttachmentIDs) > 0 && !mailbox.attachmentStorageReady() {
		return 0, relaypolicy.ErrAttachmentUnavailable
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return 0, err
	}
	defer release()
	var envelope relaypolicy.DeviceEnvelope
	var publishUntil time.Time
	var acknowledgedSequence uint64
	var acceptedMS int64
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, mailbox.sendScope())
		if err != nil {
			return err
		}
		now := gate.clock()
		if !input.ExpiresAt.After(now) {
			return relaypolicy.ErrDeviceEnvelopeUnavailable
		}
		address := relaypolicy.DeviceEnvelopeAddress{
			DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{SenderID: session.Claim.ProfileID,
				SenderDeviceID: session.Claim.DeviceID, EnvelopeID: input.EnvelopeID},
			RecipientID: input.RecipientID, RecipientDeviceID: input.RecipientDeviceID,
		}
		route, err := mailbox.checkRoute(ctx, tx, address, now)
		if err != nil {
			return err
		}
		if session.GrantID != route.SenderGrantID || ((route.RequireRevision || input.RouteRevision != 0) && route.Revision != input.RouteRevision) ||
			(mailbox.ownDeviceRevision != 0 && input.ExpiresAt.After(route.ExpiresAt)) {
			return errRelayDirectRouteDenied
		}
		envelope = relaypolicy.DeviceEnvelope{DeviceEnvelopeAddress: address,
			SenderGrantID: session.GrantID, RecipientGrantID: route.RecipientGrantID,
			ExpiresAt: input.ExpiresAt, Ciphertext: input.Ciphertext}
		publishUntil = earlierRelayDeadline(time.UnixMilli(session.ExpiresMS), route.ExpiresAt)
		publishUntil = earlierRelayDeadline(publishUntil, input.ExpiresAt)
		if err := ensureRelayDeviceMailbox(ctx, tx); err != nil {
			return err
		}
		prior, err := storedRelayEnvelopeRoute(ctx, tx, gate.authority.scope, address.DeviceEnvelopeKey)
		fresh := errors.Is(err, sql.ErrNoRows)
		if !fresh && (err != nil || !prior.Valid || prior.Int64 != route.Revision) {
			return errRelayDirectRouteDenied
		}
		// A shorter policy bounds new work. A retry of a committed
		// reservation must retain its original expiry and digest.
		if fresh && input.ExpiresAt.After(now.Add(mailbox.maxTTL)) {
			return relaypolicy.ErrDeviceEnvelopeUnavailable
		}
		if gate.pausedIngress != nil {
			if err := mailbox.checkPausedIngress(ctx, tx, now, envelope, route.ExpiresAt, input.AttachmentIDs); err != nil {
				return err
			}
		}
		checkNew := gate.checkNewGrantWork(ctx, tx, now)
		checkNew = relayCapacityCheckNewQueued(ctx, tx, gate.authority.scope, mailbox.qualifiedCapacity,
			int64(len(input.Ciphertext)), relaypolicy.ErrDeviceMailboxFull, checkNew)
		if checkNew != nil {
			checkBasis := checkNew
			checkNew = func(sender, recipient string) error {
				err := checkBasis(sender, recipient)
				if errors.Is(err, errRelayIngressPaused) {
					return mailbox.checkBoundedIngressResponse(ctx, tx, now, envelope, route.ExpiresAt, input.AttachmentIDs, gate.intakeControl)
				}
				return err
			}
		}
		record, err := relaypolicy.ReserveDeviceEnvelopeChecked(ctx, tx, gate.authority.scope, now, mailbox.limits, envelope, checkNew)
		if err != nil {
			return err
		}
		if fresh {
			if err := bindRelayEnvelopeRoute(ctx, tx, gate.authority.scope, address.DeviceEnvelopeKey, route.Revision); err != nil {
				return err
			}
		}
		if err := relaypolicy.BindDeviceAttachments(ctx, tx, gate.authority.scope, now, record,
			route.Revision, fresh, input.AttachmentIDs); err != nil {
			return err
		}
		acknowledged, err := relaypolicy.DeviceEnvelopeAcknowledged(ctx, tx, gate.authority.scope, address.DeviceEnvelopeKey)
		if err != nil {
			return err
		}
		if acknowledged {
			if record.Sequence == 0 {
				return relaypolicy.ErrDeviceMailboxJournal
			}
			acknowledgedSequence = record.Sequence
		}
		if record.Sequence == 0 {
			// A recovered reservation can reach its first broker acceptance
			// on an exact retry. A published duplicate is not fresh activity.
			acceptedMS = now.UnixMilli()
		}
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
	})
	if err != nil {
		return 0, err
	}
	if acknowledgedSequence != 0 {
		return acknowledgedSequence, nil
	}
	publish, cancel := context.WithTimeout(held, publishUntil.Sub(gate.clock()))
	defer cancel()
	sequence, err := relaypolicy.PublishDeviceEnvelope(publish, gate.authority.db, mailbox.broker, gate.authority.scope, gate.clock, envelope)
	if err == nil && sequence != 0 && acceptedMS != 0 {
		gate.recordGrantActivity(envelope.SenderID, envelope.SenderGrantID, relaypolicy.GrantActivity{SentMS: acceptedMS})
	}
	return sequence, err
}

// reconcile is a host maintenance operation. The HTTP mailbox only records
// the recipient ACK and never waits for the broker to delete it.
func (mailbox relayDeviceMailbox) reconcile(ctx context.Context, sweep *relaypolicy.DeviceMailboxCleanupSweep, batch int) (int, error) {
	cleaner, ok := mailbox.broker.(relaypolicy.DeviceMailboxCleanupBroker)
	if !ok || mailbox.gate == nil || sweep == nil {
		return 0, errRelayDirectRouteDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return 0, err
	}
	defer release()
	if err := gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		return ensureRelayDeviceMailbox(ctx, tx)
	}); err != nil {
		return 0, err
	}
	now := gate.clock()
	completed, err := sweep.Reconcile(held, gate.authority.db, cleaner, gate.authority.scope, now, batch)
	if err != nil || completed >= batch {
		return completed, err
	}
	compacted, err := relaypolicy.CompactOneDeviceEnvelopeV2Floor(held, gate.authority.db, gate.authority.scope, now)
	if compacted {
		completed++
	}
	return completed, err
}

func earlierRelayDeadline(left, right time.Time) time.Time {
	if right.Before(left) {
		return right
	}
	return left
}

func ensureRelayDeviceMailbox(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT lower(name), type, strict FROM pragma_table_list
		 WHERE schema = 'main' AND lower(name) IN (?, ?, ?, ?, ?)`,
		relayDeviceMailboxSlotsTable, relayDeviceMailboxBudgetTable,
		relayDeviceMailboxReleasedTable, relayDeviceMailboxAckTable, relayDeviceMailboxTable)
	if err != nil {
		return err
	}
	defer rows.Close()
	tables := make(map[string]bool, len(relayOptionalMailboxTables))
	for rows.Next() {
		var table, kind string
		var strict bool
		if err := rows.Scan(&table, &kind, &strict); err != nil {
			return err
		}
		if kind != "table" || !strict {
			return relaypolicy.ErrDeviceMailboxJournal
		}
		tables[table] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	mailbox, ack, released := tables[relayDeviceMailboxTable], tables[relayDeviceMailboxAckTable], tables[relayDeviceMailboxReleasedTable]
	budget, slots := tables[relayDeviceMailboxBudgetTable], tables[relayDeviceMailboxSlotsTable]
	if budget != slots || mailbox != ack || released && !mailbox || budget && !released {
		return relaypolicy.ErrDeviceMailboxJournal
	}
	if budget {
		return nil
	}
	return relaypolicy.EnsureSchema(ctx, tx)
}

func (mailbox relayDeviceMailbox) checkReceive(ctx context.Context, tx *sql.Tx, binding [32]byte, credential string,
	key relaypolicy.DeviceEnvelopeKey) (relaypolicy.DeviceMailboxRecord, time.Time, int64, error) {
	gate := mailbox.gate
	session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, mailbox.receiveScope())
	if err != nil {
		return relaypolicy.DeviceMailboxRecord{}, time.Time{}, 0, err
	}
	address := relaypolicy.DeviceEnvelopeAddress{DeviceEnvelopeKey: key, RecipientID: session.Claim.ProfileID,
		RecipientDeviceID: session.Claim.DeviceID}
	now := gate.clock()
	if err := ensureRelayDeviceMailbox(ctx, tx); err != nil {
		return relaypolicy.DeviceMailboxRecord{}, time.Time{}, 0, err
	}
	record, err := relaypolicy.ReadDeviceEnvelope(ctx, tx, gate.authority.scope, now, address)
	if err != nil {
		return relaypolicy.DeviceMailboxRecord{}, time.Time{}, 0, err
	}
	route, err := mailbox.checkRoute(ctx, tx, address, now)
	if err != nil || route.SenderGrantID != record.SenderGrantID ||
		route.RecipientGrantID != record.RecipientGrantID || session.GrantID != record.RecipientGrantID {
		return relaypolicy.DeviceMailboxRecord{}, time.Time{}, 0, errRelayDirectRouteDenied
	}
	bound, err := storedRelayEnvelopeRoute(ctx, tx, gate.authority.scope, key)
	if err != nil || !bound.Valid || bound.Int64 != route.Revision {
		return relaypolicy.DeviceMailboxRecord{}, time.Time{}, 0, errRelayDirectRouteDenied
	}
	return record, earlierRelayDeadline(time.UnixMilli(session.ExpiresMS), route.ExpiresAt), route.Revision, nil
}

// acknowledge settles only this relay's copy. The sender's delivery status
// still requires its own end-to-end authenticated receipt from the device.
func (mailbox relayDeviceMailbox) acknowledge(ctx context.Context, binding [32]byte, credential string,
	key relaypolicy.DeviceEnvelopeKey, digest [sha256.Size]byte) error {
	if binding == [32]byte{} || mailbox.gate == nil || mailbox.authorize == nil {
		return errRelayDirectRouteDenied
	}
	gate := mailbox.gate
	var profile, grant string
	var acceptedMS int64
	return gate.withCurrentCommitted(ctx, func(ctx context.Context, tx *sql.Tx) error {
		record, expires, _, err := mailbox.checkReceive(ctx, tx, binding, credential, key)
		if err != nil {
			return err
		}
		deadline := earlierRelayDeadline(expires, record.ExpiresAt)
		if !deadline.After(mailbox.gate.clock()) {
			return relaypolicy.ErrDeviceEnvelopeUnavailable
		}
		if gate.grantActivity != nil {
			already, err := relaypolicy.DeviceEnvelopeAcknowledged(ctx, tx, gate.authority.scope, key)
			if err != nil {
				return err
			}
			if !already {
				profile, grant, acceptedMS = record.RecipientID, record.RecipientGrantID, gate.clock().UnixMilli()
			}
		}
		if err := relaypolicy.AcknowledgeDeviceEnvelope(ctx, tx, mailbox.gate.authority.scope, record, digest); err != nil {
			return err
		}
		if !deadline.After(mailbox.gate.clock()) {
			return relaypolicy.ErrDeviceEnvelopeUnavailable
		}
		return nil
	}, func() {
		if acceptedMS != 0 {
			gate.recordGrantActivity(profile, grant, relaypolicy.GrantActivity{ReceivedMS: acceptedMS})
		}
	})
}

func (mailbox relayDeviceMailbox) checkDispatch(ctx context.Context, tx *sql.Tx, binding [32]byte, credential string,
	key relaypolicy.DeviceEnvelopeKey) (relaypolicy.DeviceMailboxRecord, time.Time, error) {
	record, expires, _, err := mailbox.checkReceive(ctx, tx, binding, credential, key)
	if err != nil {
		return relaypolicy.DeviceMailboxRecord{}, time.Time{}, err
	}
	acknowledged, err := relaypolicy.DeviceEnvelopeAcknowledged(ctx, tx, mailbox.gate.authority.scope, key)
	if err != nil {
		return relaypolicy.DeviceMailboxRecord{}, time.Time{}, err
	}
	if acknowledged {
		return relaypolicy.DeviceMailboxRecord{}, time.Time{}, relaypolicy.ErrDeviceEnvelopeUnavailable
	}
	return record, expires, nil
}

// dispatch derives the exact receiving device from TLS and checks current
// authority again after broker I/O. A successful write leaves the envelope
// queued for a separately authenticated device receipt.
func (mailbox relayDeviceMailbox) dispatch(ctx context.Context, binding [32]byte, credential string, key relaypolicy.DeviceEnvelopeKey,
	send func(context.Context, []byte, time.Time) error) error {
	if binding == [32]byte{} || mailbox.gate == nil || mailbox.broker == nil || mailbox.authorize == nil || send == nil {
		return errRelayDirectRouteDenied
	}
	gate := mailbox.gate
	var record relaypolicy.DeviceMailboxRecord
	err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		record, _, err = mailbox.checkDispatch(ctx, tx, binding, credential, key)
		return err
	})
	if err != nil {
		return err
	}
	ciphertext, err := relaypolicy.ReadPublishedDeviceEnvelope(ctx, mailbox.broker, gate.authority.scope, record)
	if err != nil {
		return err
	}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	var expires time.Time
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		current, sessionExpiry, err := mailbox.checkDispatch(ctx, tx, binding, credential, key)
		if err != nil {
			return err
		}
		if current != record {
			return errRelayDirectRouteDenied
		}
		expires = sessionExpiry
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
	})
	if err != nil {
		return err
	}
	now := gate.clock()
	handoff, cancel := context.WithTimeout(held, min(record.ExpiresAt.Sub(now), expires.Sub(now)))
	defer cancel()
	if err := handoff.Err(); err != nil {
		return err
	}
	if err := send(handoff, ciphertext, record.ExpiresAt); err != nil {
		return err
	}
	return handoff.Err()
}
