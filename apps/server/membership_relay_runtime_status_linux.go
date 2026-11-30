package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayRuntimeStatusSocket = "runtime-status.sock"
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

// The qualified embedded owner may answer a local, one-shot offer. This
// watcher never creates a Server listener or triggers a checkpoint.
func startStandaloneRelayRuntimeStatus(ctx context.Context, mailbox relayDeviceMailbox, configured *relayCheckpointWirePolicy) func() {
	broker, embedded := mailbox.broker.(*embeddedRelayBroker)
	if !embedded || configured == nil || mailbox.gate == nil {
		return func() {}
	}
	dir, err := openRelayComposeHostDirectory(relayComposeAuthorityDirectory)
	if err != nil {
		return func() {}
	}
	secret, err := readRelayComposeHostKey(dir)
	defer clear(secret[:])
	if err != nil || !hmac.Equal(secret[:], mailbox.gate.secret[:]) {
		_ = syscall.Close(dir)
		return func() {}
	}
	endpoint := filepath.Join("/proc/self/fd", strconv.Itoa(dir), relayRuntimeStatusSocket)
	transport := relayHostUnixTransport{path: endpoint, composeHost: true}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer syscall.Close(dir)
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		var last relayComposeCheckpointOffer
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				offer, valid := inspectRelayComposeCheckpointOffer(endpoint)
				if valid && offer != last && ctx.Err() == nil {
					last = offer
					serveRelayRuntimeStatusOffer(ctx, transport, offer, mailbox, broker)
				}
			}
		}
	}()
	return func() { cancel(); <-done }
}

func serveRelayRuntimeStatusOffer(ctx context.Context, transport relayHostUnixTransport, offer relayComposeCheckpointOffer,
	mailbox relayDeviceMailbox, broker *embeddedRelayBroker) {
	ctx, cancel := context.WithTimeout(ctx, relayHostObservationMaxMillis*time.Millisecond)
	defer cancel()
	connection, err := transport.open(ctx)
	if err != nil {
		return
	}
	defer connection.Close()
	stop := context.AfterFunc(ctx, func() { _ = connection.SetDeadline(time.Now()) })
	defer stop()
	nonce, err := readRelayCheckpointFrame(connection, 32)
	if err != nil || len(nonce) != 32 || [32]byte(nonce) == ([32]byte{}) {
		return
	}
	// One challenge, followed by the writer's half-close.
	var trailing [1]byte
	if _, err := connection.Read(trailing[:]); err != io.EOF {
		return
	}
	if current, valid := inspectRelayComposeCheckpointOffer(transport.path); !valid || current != offer {
		return
	}
	var response []byte
	sample, cancelSample := context.WithTimeout(ctx, relayRuntimeStatusSampleLimit)
	err = collectRelayRuntimeStatus(sample, mailbox, broker, func(held context.Context, observation verifiedRelayHostObservation, snapshot relayRuntimeStatus) error {
		if current, valid := inspectRelayComposeCheckpointOffer(transport.path); !valid || current != offer || held.Err() != nil {
			return errRelayHostObservationDenied
		}
		raw, err := json.Marshal(snapshot)
		if err != nil {
			return err
		}
		gate := mailbox.gate
		mac, err := relayRuntimeStatusMAC(gate.secret, gate.runtime.hostBinding(gate.project), observation.head, nonce, raw)
		if err != nil {
			return err
		}
		response = append(mac, raw...)
		return nil
	})
	cancelSample()
	if err != nil {
		return
	}
	// Manager rechecks the attested head after receipt. The room fence is
	// released before any socket write so a slow reader cannot hold it.
	_ = writeRelayCheckpointFrame(connection, response, relayRuntimeStatusLimit)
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
		snapshot.Metrics["profiles"] = relayRuntimeMetric{Value: int64(occupancy.ActiveProfiles)}
		snapshot.Metrics["externalProfiles"] = relayRuntimeMetric{Value: int64(occupancy.ExternalProfiles)}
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
