package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"

	"pawtalk/server/internal/relaypolicy"
)

// Hold the candidate lease through the caller's SQLite checks and file reads.
// The manifest comes from the separately verified Relay archive.
func verifyRecoveredRelayPayload(ctx context.Context, dataDir string, scope relaypolicy.FriendCodeScope, input io.Reader,
	verifyMembership func([]relayAttachmentCheckpointEntry) error,
) error {
	const limit = relayCheckpointWireFrameLimit
	raw, err := io.ReadAll(io.LimitReader(input, limit+1))
	var entries []relayAttachmentCheckpointEntry
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &entries) != nil || entries == nil {
		return errRelayAttachmentCheckpointInvalid
	}
	canonical, err := json.Marshal(entries)
	if err != nil || !bytes.Equal(raw, canonical) {
		return errRelayAttachmentCheckpointInvalid
	}
	previous := ""
	for _, entry := range entries {
		if entry.ID <= previous || !validHexID(entry.ID, 64) || !validHexID(entry.SHA256, 64) ||
			entry.Size <= 0 || entry.Size > relayHostSafeInteger {
			return errRelayAttachmentCheckpointInvalid
		}
		previous = entry.ID
	}
	name, err := relayPayloadScopeName(scope)
	if err != nil {
		return err
	}
	lease, err := acquireRelayPayloadLease(dataDir)
	if err != nil {
		return err
	}
	defer lease.close()
	if lease.root == nil {
		return errRelayPayloadUnavailable
	}
	generation, err := openRelayPayloadRoot(lease.root, name)
	if err != nil {
		return err
	}
	defer generation.Close()
	active, retired, err := relayPayloadScopeState(generation)
	if err != nil || !active || retired {
		return errRelayPayloadUnavailable
	}
	payload, err := openRelayPayloadRoot(generation, "active")
	if err != nil {
		return err
	}
	defer payload.Close()
	attachments, err := openRelayPayloadRoot(payload, "attachments")
	if err != nil {
		return err
	}
	defer attachments.Close()
	if err := verifyMembership(entries); err != nil {
		return err
	}
	return verifyRelayAttachmentEntries(ctx, attachments, entries)
}
