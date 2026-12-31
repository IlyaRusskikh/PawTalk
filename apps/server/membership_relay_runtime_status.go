package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayRuntimeStatusLimit = 4096
const relayRuntimeStatusSampleLimit = time.Second
const relayRuntimeStatusSessionLimit = 200 * time.Millisecond
const relayRuntimeStatusDiskOffer byte = 2
const relayCommunityGuardLiveOffer byte = 7

type relayRuntimeMetric struct {
	Value int64  `json:"value"`
	Limit *int64 `json:"limit,omitempty"`
}

type relayRuntimeStatus struct {
	Version            int                           `json:"version"`
	ServerID           string                        `json:"serverId"`
	ObservedAtMS       int64                         `json:"observedAtMs"`
	DesiredMode        string                        `json:"desiredMode"`
	AppliedMode        *string                       `json:"appliedMode"`
	Health             string                        `json:"health"`
	Pressure           string                        `json:"pressure"`
	Metrics            map[string]relayRuntimeMetric `json:"metrics"`
	Disk               *relayRuntimeDiskObservation  `json:"disk,omitempty"`
	brokerSampleFailed bool
	ingressConstrained *bool
}

type relayRuntimeDiskObservation struct {
	ObservedAtMS int64 `json:"observedAtMs"`
	ExpiresAtMS  int64 `json:"expiresAtMs"`
	FreeBytes    int64 `json:"freeBytes"`
	Minimum      int64 `json:"minimum"`
	Recovery     int64 `json:"recovery"`
}

func relayRuntimeStatusOffer(challenge []byte) (byte, bool) {
	switch len(challenge) {
	case 32:
		return 0, [32]byte(challenge) != ([32]byte{})
	case 33:
		return challenge[0], (challenge[0] == relayRuntimeStatusDiskOffer || challenge[0] == relayOperationsOffer || challenge[0] == relayCommunityGuardLiveOffer) &&
			[32]byte(challenge[1:]) != ([32]byte{})
	default:
		return 0, false
	}
}

func relayRuntimeStatusMAC(secret [32]byte, binding relayHostBinding, head relayHostAuthorityHead, offer byte, challenge, body []byte) ([]byte, error) {
	digest := sha256.Sum256(body)
	domain := "pawtalk-relay-runtime-status-reply-v1"
	switch offer {
	case relayOperationsOffer:
		domain = "pawtalk-relay-operations-reply-v1"
	case relayGrantInventoryOffer:
		domain = "pawtalk-relay-grant-inventory-reply-v1"
	case relayCommunityGuardLiveOffer:
		domain = "pawtalk-community-disclosure-guard-live-reply-v1"
	}
	return relayHostMAC(secret, domain, binding.Project, binding.RelayID,
		binding.Generation, binding.RuntimeID, strconv.FormatInt(head.Revision, 10), head.Operation, head.Digest,
		hex.EncodeToString(challenge), hex.EncodeToString(digest[:]))
}

func collectRelayPrivateStatusReply(ctx context.Context, mailbox relayDeviceMailbox, broker *embeddedRelayBroker,
	challenge []byte, samePeer func() bool) (relayHostAuthorityHead, []byte, error) {
	if len(challenge) == relayOperatorCommandBytes && challenge[0] == relayOperatorControlOffer {
		return collectRelayHostOperatorReply(ctx, mailbox.gate, challenge, samePeer)
	}
	if len(challenge) == relayIntakeCommandBytes && challenge[0] == relayIntakeControlOffer {
		gate := mailbox.gate
		head, raw, err := collectRelayIntakeControlReply(ctx, gate, challenge, samePeer)
		if err != nil {
			return relayHostAuthorityHead{}, nil, err
		}
		digest := sha256.Sum256(raw)
		mac, err := relayIntakeControlReplyMAC(gate.secret, gate.runtime.hostBinding(gate.project), head, challenge, digest[:])
		return head, append(mac, raw...), err
	}
	offer, valid := relayRuntimeStatusOffer(challenge)
	cursor := ""
	if len(challenge) >= 33 && len(challenge) <= 33+relayGrantInventoryCursorLimit && challenge[0] == relayGrantInventoryOffer {
		offer, valid = relayGrantInventoryOffer, [32]byte(challenge[1:33]) != ([32]byte{})
		cursor = string(challenge[33:])
	}
	if !valid || ctx.Err() != nil || !samePeer() {
		return relayHostAuthorityHead{}, nil, errRelayHostObservationDenied
	}
	sample, cancel := context.WithTimeout(ctx, relayRuntimeStatusSampleLimit)
	defer cancel()
	gate := mailbox.gate
	var head relayHostAuthorityHead
	var response []byte
	frame := func(held context.Context, observation verifiedRelayHostObservation, raw []byte, err error) error {
		if err != nil {
			return err
		}
		if held.Err() != nil || !samePeer() {
			return errRelayHostObservationDenied
		}
		head = observation.head
		mac, err := relayRuntimeStatusMAC(gate.secret, gate.runtime.hostBinding(gate.project), head, offer, challenge, raw)
		if err != nil {
			return err
		}
		response = append(mac, raw...)
		return nil
	}
	if offer == relayGrantInventoryOffer {
		err := collectRelayGrantInventory(sample, gate, cursor, func(held context.Context, observation verifiedRelayHostObservation, page relayGrantInventoryPage) error {
			raw, err := json.Marshal(page)
			return frame(held, observation, raw, err)
		})
		return head, response, err
	}
	if offer == relayCommunityGuardLiveOffer {
		if gate == nil || gate.authority.db == nil || !samePeer() {
			return head, nil, errRelayHostObservationDenied
		}
		scope, current, runtimeID, instance, ok := mailbox.communityDisclosureProbe.snapshot()
		if !ok || !samePeer() {
			return head, nil, errRelayHostObservationDenied
		}
		currentF, err := gate.authority.readStartupHead(sample)
		if err != nil {
			return head, nil, err
		}
		confirmedScope, confirmedHead, confirmedRuntime, confirmedInstance, currentGuard := mailbox.communityDisclosureProbe.snapshot()
		if !currentGuard || confirmedScope != scope || confirmedHead != current ||
			confirmedRuntime != runtimeID || confirmedInstance != instance || !samePeer() {
			return head, nil, errRelayHostObservationDenied
		}
		raw, err := json.Marshal(struct {
			Scope     relayCommunityAuthorityScope `json:"scope"`
			Head      relayCommunityAuthorityHead  `json:"head"`
			RuntimeID string                       `json:"runtimeId"`
			Instance  string                       `json:"instance"`
		}{scope, current, runtimeID, instance})
		if err != nil || sample.Err() != nil || !samePeer() {
			return head, nil, errRelayHostObservationDenied
		}
		mac, err := relayRuntimeStatusMAC(gate.secret, gate.runtime.hostBinding(gate.project), currentF,
			offer, challenge, raw)
		if err != nil {
			return head, nil, err
		}
		return currentF, append(mac, raw...), nil
	}
	err := collectRelayRuntimeStatus(sample, mailbox, broker, func(held context.Context, observation verifiedRelayHostObservation, snapshot relayRuntimeStatus) error {
		raw, err := gate.marshalRelayRuntimeStatus(offer, snapshot)
		return frame(held, observation, raw, err)
	})
	return head, response, err
}

func (gate *relayAuthorityGate) marshalRelayRuntimeStatus(offer byte, status relayRuntimeStatus) ([]byte, error) {
	if offer == relayOperationsOffer {
		operations, valid := gate.operations.snapshot(gate.clock, status)
		if !valid {
			return nil, errRelayHostObservationDenied
		}
		return json.Marshal(operations)
	}
	if offer != relayRuntimeStatusDiskOffer {
		status.Disk = nil
	}
	return json.Marshal(status)
}

func collectRelayRuntimeStatus(ctx context.Context, mailbox relayDeviceMailbox, broker *embeddedRelayBroker,
	send func(context.Context, verifiedRelayHostObservation, relayRuntimeStatus) error) error {
	return collectRelayRuntimeStatusAuthorized(ctx, mailbox, broker, nil, send)
}

func collectRelayRuntimeStatusAuthorized(ctx context.Context, mailbox relayDeviceMailbox, broker *embeddedRelayBroker,
	authorize func(context.Context, *sql.Tx) error, send func(context.Context, verifiedRelayHostObservation, relayRuntimeStatus) error) error {
	gate := mailbox.gate
	if gate == nil || gate.runtime == nil || send == nil {
		return errRelayHostObservationDenied
	}
	fence := gate.runtime.store.relayEffectFence()
	if !fence.TryLock() {
		return errRelayHostObservationDenied
	}
	held, observation, release, err := gate.holdCurrentFenced(ctx, fence.Unlock)
	if err != nil {
		return err
	}
	defer release()
	now := gate.clock()
	snapshot := relayRuntimeStatus{Version: 1, ObservedAtMS: now.UnixMilli(), DesiredMode: "running",
		Health: "unknown", Pressure: "unknown", Metrics: make(map[string]relayRuntimeMetric)}
	if gate.pausedIngress != nil {
		snapshot.DesiredMode = "paused-ingress"
	}
	if gate.pausedIngress != nil || gate.intakeControl != nil {
		snapshot.AppliedMode = new(snapshot.DesiredMode)
	}
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		if authorize != nil {
			if err := authorize(ctx, tx); err != nil {
				return err
			}
		}
		if err := tx.QueryRowContext(ctx, `SELECT server_id FROM main.server_state WHERE id=1`).Scan(&snapshot.ServerID); err != nil {
			return err
		}
		if !validHexID(snapshot.ServerID, 32) || snapshot.ObservedAtMS <= 0 || snapshot.ObservedAtMS > relayHostSafeInteger {
			return errRelayHostObservationDenied
		}
		occupancy, err := relaypolicy.OccupancyAt(ctx, tx, now)
		if err != nil {
			return err
		}
		profiles := relayRuntimeMetric{Value: int64(occupancy.ActiveProfiles)}
		externalProfiles := relayRuntimeMetric{Value: int64(occupancy.ExternalProfiles)}
		if capacity := mailbox.admissionCapacity; capacity != nil {
			profiles.Limit = new(int64(capacity.TotalProfiles))
			externalProfiles.Limit = new(int64(capacity.TotalProfiles - capacity.ReservedMembers))
		}
		snapshot.Metrics["profiles"] = profiles
		snapshot.Metrics["externalProfiles"] = externalProfiles
		var grants int64
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM main.relay_admission_grants`).Scan(&grants); err != nil {
			return err
		}
		snapshot.Metrics["grantRecords"] = relayRuntimeMetric{Value: grants}
		if mailbox.attachments != nil {
			var total int64
			scope := gate.authority.scope
			if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(ciphertext_bytes), 0) FROM main.relay_attachments
				WHERE relay_id=? AND generation_id=? AND state<>?`, scope.RelayID, scope.GenerationID,
				relaypolicy.AttachmentReleased).Scan(&total); err != nil {
				return err
			}
			snapshot.Metrics["attachmentBytes"] = relayRuntimeMetric{Value: total, Limit: new(mailbox.attachments.limits.MaxReservedBytes)}
		}
		return nil
	})
	if err != nil {
		return err
	}
	snapshot.Disk = gate.resourcePressure.diskObservation(now)
	if gate.resourcePressure != nil {
		snapshot.ingressConstrained = new(gate.resourcePressure.constrained(now))
	}
	sessionSample, cancelSessions := context.WithTimeout(held, relayRuntimeStatusSessionLimit)
	var sessionMetric relayRuntimeMetric
	sessionErr := gate.authorityTransaction(sessionSample, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		sessionMetric, err = gate.runtime.sampleAuthorizedSessions(ctx, tx, "")
		return err
	})
	cancelSessions()
	if sessionErr == nil {
		snapshot.Metrics["connections"] = sessionMetric
	}
	if broker != nil && broker.mu.TryRLock() {
		if broker.stream != nil {
			brokerRead, cancelBrokerRead := context.WithTimeout(held, 250*time.Millisecond)
			info, infoErr := broker.stream.Info(brokerRead)
			cancelBrokerRead()
			if infoErr == nil && info != nil && info.State.Bytes <= relayHostSafeInteger && info.Config.MaxBytes > 0 &&
				info.Config.MaxBytes <= relayHostSafeInteger && info.Config.MaxBytes == broker.backupMaxStoreBytes {
				snapshot.Metrics["queueBytes"] = relayRuntimeMetric{Value: int64(info.State.Bytes), Limit: new(info.Config.MaxBytes)}
			} else {
				snapshot.brokerSampleFailed = true
			}
		}
		broker.mu.RUnlock()
	}
	for _, metric := range snapshot.Metrics {
		if metric.Value < 0 || metric.Value > relayHostSafeInteger ||
			(metric.Limit != nil && (*metric.Limit < 0 || *metric.Limit > relayHostSafeInteger)) {
			return errRelayHostObservationDenied
		}
		if metric.Limit != nil && metric.Value > *metric.Limit {
			snapshot.Pressure = "over-limit"
		}
	}
	if held.Err() != nil {
		return held.Err()
	}
	return send(held, observation, snapshot)
}

// Count credentials that can still authorize at least one of their scopes.
// The room fence is held, but the session table mutex must not cover SQL.
func (runtime *relaySessionRuntime) sampleAuthorizedSessions(ctx context.Context, tx *sql.Tx, profileID string) (relayRuntimeMetric, error) {
	if !runtime.mu.TryLock() {
		return relayRuntimeMetric{}, errRelaySessionDenied
	}
	// Admission may observe the clock between the room sample and this lock.
	// Take the session timestamp under the lock without advancing its clock.
	now := runtime.clock().Truncate(time.Millisecond)
	nowMS := now.UnixMilli()
	if runtime.closed || nowMS < runtime.lastMS {
		runtime.mu.Unlock()
		return relayRuntimeMetric{}, errRelaySessionDenied
	}
	live := make(map[[sha256.Size]byte]relaySessionEntry, len(runtime.active))
	for digest, entry := range runtime.active {
		if (profileID == "" || entry.Claim.ProfileID == profileID) && nowMS >= entry.IssuedMS && nowMS < entry.ExpiresMS {
			live[digest] = entry
		}
	}
	runtime.mu.Unlock()
	type sessionIdentity struct {
		claim  relaySessionClaim
		grant  string
		device [32]byte
	}
	authorized := make(map[sessionIdentity]bool)
	for digest, entry := range live {
		if err := ctx.Err(); err != nil {
			return relayRuntimeMetric{}, err
		}
		scope := sessionIdentity{entry.Claim, entry.GrantID, entry.DeviceKey}
		allowed, checked := authorized[scope]
		if !checked {
			var err error
			allowed, err = runtime.sessionAuthorityLive(ctx, tx, entry, now)
			if err != nil {
				return relayRuntimeMetric{}, err
			}
			authorized[scope] = allowed
		}
		if !allowed {
			delete(live, digest)
		}
	}
	if !runtime.mu.TryLock() {
		return relayRuntimeMetric{}, errRelaySessionDenied
	}
	defer runtime.mu.Unlock()
	finishedMS := runtime.clock().UnixMilli()
	if runtime.closed || finishedMS < nowMS || finishedMS < runtime.lastMS || ctx.Err() != nil {
		return relayRuntimeMetric{}, errRelaySessionDenied
	}
	count := int64(0)
	for digest, entry := range live {
		if runtime.active[digest] == entry {
			count++
		}
	}
	return relayRuntimeMetric{Value: count, Limit: new(int64(runtime.limits.MaxActive))}, nil
}

func (runtime *relaySessionRuntime) sessionAuthorityLive(ctx context.Context, tx *sql.Tx, entry relaySessionEntry, now time.Time) (bool, error) {
	selection := relaySessionGrantSelection{issuedGrantID: entry.GrantID}
	for scopes := entry.Claim.Scopes; scopes != 0; scopes &= scopes - 1 {
		scope := scopes & -scopes
		authority, err := runtime.checkAuthority(ctx, tx, entry.Claim, scope, selection, now)
		switch {
		case err == nil:
			if authority.DeviceKey == entry.DeviceKey && authority.GrantID == entry.GrantID {
				return true, nil
			}
		case errors.Is(err, errRelaySessionDenied), errors.Is(err, errRelayRosterDenied), errors.Is(err, sql.ErrNoRows),
			errors.Is(err, relaypolicy.ErrGrantNotFound), errors.Is(err, relaypolicy.ErrGrantAmbiguous):
		default:
			return false, err
		}
	}
	return false, nil
}
