package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayRuntimeStatusLimit = 4096
const relayRuntimeStatusSampleLimit = time.Second

type relayRuntimeMetric struct {
	Value int64  `json:"value"`
	Limit *int64 `json:"limit,omitempty"`
}

type relayRuntimeStatus struct {
	Version      int                           `json:"version"`
	ServerID     string                        `json:"serverId"`
	ObservedAtMS int64                         `json:"observedAtMs"`
	DesiredMode  string                        `json:"desiredMode"`
	AppliedMode  *string                       `json:"appliedMode"`
	Health       string                        `json:"health"`
	Pressure     string                        `json:"pressure"`
	Metrics      map[string]relayRuntimeMetric `json:"metrics"`
}

func relayRuntimeStatusMAC(secret [32]byte, binding relayHostBinding, head relayHostAuthorityHead, nonce, body []byte) ([]byte, error) {
	digest := sha256.Sum256(body)
	return relayHostMAC(secret, "pawtalk-relay-runtime-status-reply-v1", binding.Project, binding.RelayID,
		binding.Generation, binding.RuntimeID, strconv.FormatInt(head.Revision, 10), head.Operation, head.Digest,
		hex.EncodeToString(nonce), hex.EncodeToString(digest[:]))
}

func collectRelayRuntimeStatus(ctx context.Context, mailbox relayDeviceMailbox, broker *embeddedRelayBroker,
	send func(context.Context, verifiedRelayHostObservation, relayRuntimeStatus) error) error {
	gate := mailbox.gate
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
		snapshot.AppliedMode = new(snapshot.DesiredMode)
	}
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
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
	if broker.mu.TryRLock() {
		if broker.stream != nil {
			brokerRead, cancelBrokerRead := context.WithTimeout(held, 250*time.Millisecond)
			info, infoErr := broker.stream.Info(brokerRead)
			cancelBrokerRead()
			if infoErr == nil && info.State.Bytes <= relayHostSafeInteger && info.Config.MaxBytes > 0 &&
				info.Config.MaxBytes <= relayHostSafeInteger && info.Config.MaxBytes == broker.backupMaxStoreBytes {
				snapshot.Metrics["queueBytes"] = relayRuntimeMetric{Value: int64(info.State.Bytes), Limit: new(info.Config.MaxBytes)}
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
