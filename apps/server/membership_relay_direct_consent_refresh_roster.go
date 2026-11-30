package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// The proof starts at the current roster and walks its signed predecessors to
// the original head. A device absent from any intervening roster is ineligible.
func verifyRelayRetainedDevice(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, now time.Time,
	device relayDirectRoutePairDevice, previousHead, currentHead string,
) error {
	if tx == nil || !validHexID(previousHead, 64) || !validHexID(currentHead, 64) {
		return errRelayDirectRouteDenied
	}
	current, err := loadRelayRoster(ctx, tx, scope, device.ProfileID)
	if err != nil || current.quarantined || current.head != currentHead ||
		current.proof.Record.ExpiresMS <= now.UnixMilli() {
		return errRelayDirectRouteDenied
	}
	deviceKey := relayRosterDeviceKey(current.proof.Record, device.DeviceID)
	if deviceKey == "" {
		return errRelayDirectRouteDenied
	}
	if previousHead == currentHead {
		return nil
	}
	present, err := relayStrictRouteTablePresent(ctx, tx, relayRosterHistoryTable)
	if err != nil {
		return err
	}
	if !present {
		return errRelayDirectRouteDenied
	}

	revision := current.proof.Record.Revision
	rows, err := tx.QueryContext(ctx, `
		SELECT revision, proof FROM main.relay_session_roster_history
		WHERE relay_id=? AND generation_id=? AND profile_id=? AND revision>=? AND revision<?
		ORDER BY revision DESC`, scope.RelayID, scope.GenerationID, device.ProfileID, revision-relayRosterHistoryLimit, revision)
	if err != nil {
		return err
	}
	defer rows.Close()

	next := current.verifiedRelayRoster
	for rows.Next() {
		var storedRevision int64
		var encoded string
		if err := rows.Scan(&storedRevision, &encoded); err != nil {
			return err
		}
		var proof relayRosterProof
		if len(encoded) > relayRosterProofLimit || json.Unmarshal([]byte(encoded), &proof) != nil ||
			storedRevision != proof.Record.Revision {
			return errRelayDirectRouteDenied
		}
		previous, err := verifyRelayRoster(proof)
		if err != nil || !relayRosterFollows(previous, next) || relayRosterDeviceKey(proof.Record, device.DeviceID) != deviceKey {
			return errRelayDirectRouteDenied
		}
		if previous.head == previousHead {
			return nil
		}
		next = previous
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return errRelayDirectRouteDenied
}

func relayRosterDeviceKey(record relayRosterRecord, deviceID string) string {
	for _, entry := range record.Devices {
		if entry.DeviceID == deviceID {
			return entry.DeviceKey
		}
	}
	return ""
}
