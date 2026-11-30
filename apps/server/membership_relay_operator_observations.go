package main

import (
	"context"
	"database/sql"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayOperatorHealthPath = "/api/v3/relay/operator/health"
	relayOperatorAuditPath  = "/api/v3/relay/operator/audit"
)

type relayOperatorHealthReply struct {
	Head              relayHostAuthorityHead `json:"head"`
	Health            relayRuntimeStatus     `json:"health"`
	DiskPressure      string                 `json:"diskPressure"`
	BrokerObservation string                 `json:"brokerObservation"`
}

type relayOperatorAuditReply struct {
	Head                      relayHostAuthorityHead  `json:"head"`
	Version                   int                     `json:"version"`
	ObservedAtMS              int64                   `json:"observedAtMs"`
	CoverageStartedAtMS       int64                   `json:"coverageStartedAtMs"`
	EarlierWindowsUnavailable bool                    `json:"earlierWindowsUnavailable"`
	Windows                   []relayOperationsWindow `json:"windows"`
}

func collectRelayOperatorHealth(ctx context.Context, mailbox relayDeviceMailbox, bearer string) (relayOperatorHealthReply, error) {
	sample, cancel := context.WithTimeout(ctx, relayRuntimeStatusSampleLimit)
	defer cancel()
	broker, _ := mailbox.broker.(*embeddedRelayBroker)
	var reply relayOperatorHealthReply
	err := collectRelayRuntimeStatusAuthorized(sample, mailbox, broker, func(ctx context.Context, tx *sql.Tx) error {
		_, _, err := mailbox.gate.RequireRelayOperator(ctx, tx, bearer, relaypolicy.RelayOperatorView)
		return err
	}, func(_ context.Context, observation verifiedRelayHostObservation, status relayRuntimeStatus) error {
		reply = relayOperatorHealthReply{Head: observation.head, DiskPressure: "unknown", BrokerObservation: "unknown"}
		if status.Disk != nil {
			reply.DiskPressure = "normal"
			if status.Disk.FreeBytes <= status.Disk.Minimum {
				reply.DiskPressure = "low"
			}
			// Only the local Manager receives host disk bytes and thresholds.
			status.Disk = nil
		}
		if _, observed := status.Metrics["queueBytes"]; observed {
			reply.BrokerObservation = "observed"
		} else if status.brokerSampleFailed {
			reply.BrokerObservation = "failed"
		}
		if status.Pressure == "unknown" && status.ingressConstrained != nil {
			status.Pressure = "normal"
			if *status.ingressConstrained {
				status.Pressure = "constrained"
			}
		}
		reply.Health = status
		return nil
	})
	return reply, err
}

func collectRelayOperatorAudit(ctx context.Context, gate *relayAuthorityGate, bearer string) (relayOperatorAuditReply, error) {
	if gate == nil || gate.runtime == nil || gate.operations == nil {
		return relayOperatorAuditReply{}, errRelayHostObservationDenied
	}
	sample, cancel := context.WithTimeout(ctx, relayRuntimeStatusSampleLimit)
	defer cancel()
	fence := gate.runtime.store.relayEffectFence()
	if !fence.TryLock() {
		return relayOperatorAuditReply{}, errRelayHostObservationDenied
	}
	held, observation, release, err := gate.holdCurrentFenced(sample, fence.Unlock)
	if err != nil {
		return relayOperatorAuditReply{}, err
	}
	defer release()
	if err := gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		_, _, err := gate.RequireRelayOperator(ctx, tx, bearer, relaypolicy.RelayOperatorView|relaypolicy.RelayOperatorAuditView)
		return err
	}); err != nil {
		return relayOperatorAuditReply{}, err
	}
	// This projection includes only the in-memory aggregate event windows.
	// The longer retained Manager journal remains inside the Host boundary.
	recent, valid := gate.operations.snapshot(gate.clock, relayRuntimeStatus{ObservedAtMS: gate.clock().UnixMilli()})
	if !valid || held.Err() != nil {
		return relayOperatorAuditReply{}, errRelayHostObservationDenied
	}
	return relayOperatorAuditReply{Head: observation.head, Version: recent.Version, ObservedAtMS: recent.ObservedAtMS,
		CoverageStartedAtMS: recent.CoverageStartedAtMS, EarlierWindowsUnavailable: recent.EarlierWindowsUnavailable,
		Windows: recent.Windows}, nil
}
