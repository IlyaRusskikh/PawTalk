package main

import (
	"context"
	"io"

	"pawtalk/server/internal/relaypolicy"
)

// Hold the candidate lease through the caller's SQLite checks and file reads.
// The manifest comes from the separately verified Relay archive.
func verifyRecoveredRelayPayload(ctx context.Context, dataDir string, scope relaypolicy.FriendCodeScope, input io.Reader,
	verifyMembership func([]relayAttachmentCheckpointEntry) error,
) error {
	entries, err := readRecoveredRelayAttachmentManifest(input)
	if err != nil {
		return err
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
