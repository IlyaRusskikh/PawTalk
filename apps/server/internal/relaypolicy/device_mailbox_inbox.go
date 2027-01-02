package relaypolicy

import (
	"context"
	"database/sql"
)

const DeviceInboxPageLimit = 16
const OwnDeviceContentRevisionFloor int64 = 1 << 50

type DeviceInboxCandidate struct {
	DeviceEnvelopeKey
	Pending bool
}

// DeviceInboxCandidates bounds work before visibility filtering. Index order
// allows even a fully filtered page to advance without reading broker payloads.
func DeviceInboxCandidates(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	profileID, deviceID, grantID string, after DeviceEnvelopeKey) ([]DeviceInboxCandidate, error) {
	return deviceInboxCandidates(ctx, tx, scope, profileID, deviceID, grantID, "", after, 0)
}

func OwnDeviceInboxCandidates(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	profileID, deviceID, grantID, senderDevice string, after DeviceEnvelopeKey) ([]DeviceInboxCandidate, error) {
	if !validGrantID(senderDevice) || senderDevice == deviceID {
		return nil, ErrDeviceEnvelopeUnavailable
	}
	return deviceInboxCandidates(ctx, tx, scope, profileID, deviceID, grantID, senderDevice, after, 1)
}

func OwnDeviceContentInboxCandidates(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	profileID, deviceID, grantID, senderDevice string, after DeviceEnvelopeKey) ([]DeviceInboxCandidate, error) {
	if !validGrantID(senderDevice) || senderDevice == deviceID {
		return nil, ErrDeviceEnvelopeUnavailable
	}
	return deviceInboxCandidates(ctx, tx, scope, profileID, deviceID, grantID, senderDevice, after, 2)
}

func deviceInboxCandidates(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	profileID, deviceID, grantID, senderDevice string, after DeviceEnvelopeKey, purpose int) ([]DeviceInboxCandidate, error) {
	if tx == nil || !scope.valid() || !validGrantID(profileID) || !validGrantID(deviceID) || !validGrantID(grantID) {
		return nil, ErrDeviceEnvelopeUnavailable
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT m.sender_id, m.sender_device_id, m.envelope_id,
		       m.broker_sequence IS NOT NULL AND a.envelope_id IS NULL AND r.envelope_id IS NULL
		  FROM main.relay_device_mailbox AS m INDEXED BY relay_device_mailbox_inbox
		  LEFT JOIN main.relay_device_mailbox_ack AS a
		    USING (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
		  LEFT JOIN main.relay_device_mailbox_released AS r
		    USING (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
		  LEFT JOIN main.relay_device_mailbox_route_revision AS v
		    USING (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
		 WHERE m.relay_id = ? AND m.generation_id = ? AND m.recipient_id = ? AND m.recipient_device_id = ?
		   AND m.recipient_grant_id = ?
		   AND ((? = 0 AND substr(m.envelope_id,1,4) <> 'own-')
		     OR (? IN (1,2) AND m.sender_id = m.recipient_id AND m.sender_device_id = ?
		       AND substr(m.envelope_id,1,4) = 'own-' AND v.route_revision IS NOT NULL
		       AND ((? = 1 AND v.route_revision < ?) OR (? = 2 AND v.route_revision > ?))))
		   AND (m.sender_id, m.sender_device_id, m.envelope_id) > (?, ?, ?)
		 ORDER BY m.sender_id, m.sender_device_id, m.envelope_id
		 LIMIT ?`, scope.RelayID, scope.GenerationID, profileID, deviceID, grantID,
		purpose, purpose, senderDevice, purpose, OwnDeviceContentRevisionFloor,
		purpose, OwnDeviceContentRevisionFloor,
		after.SenderID, after.SenderDeviceID, after.EnvelopeID, DeviceInboxPageLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	page := make([]DeviceInboxCandidate, 0, DeviceInboxPageLimit)
	for rows.Next() {
		var entry DeviceInboxCandidate
		if err := rows.Scan(&entry.SenderID, &entry.SenderDeviceID, &entry.EnvelopeID, &entry.Pending); err != nil {
			return nil, err
		}
		page = append(page, entry)
	}
	return page, rows.Err()
}
