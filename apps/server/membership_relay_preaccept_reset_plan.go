package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"

	"pawtalk/server/internal/relaypolicy"
)

const relayPreacceptResetPlanMaxBytes = 12_000_000

// The stopped, pinned Server plans from an independently checked Host policy.
// This command has no volume mount and never writes an authority or payload.
func planRelayPreacceptResetFromHostRows(ctx context.Context, scope relaypolicy.FriendCodeScope,
	operation, policyDigest string, input io.Reader) (relayHostAuthorityHead, error) {
	return planRelayProtectedResetFromHostRows(ctx, scope, operation, policyDigest, input, 4)
}

// F5 uses the same canonical Host ban projection as F4, but a distinct
// decision-head schema and authority digest. Planning never opens the room.
func planRelayDecisionResetFromHostRows(ctx context.Context, scope relaypolicy.FriendCodeScope,
	operation, policyDigest string, input io.Reader) (relayHostAuthorityHead, error) {
	return planRelayProtectedResetFromHostRows(ctx, scope, operation, policyDigest, input, 5)
}

func planRelaySuccessorPreKeyResetFromHostRows(ctx context.Context, scope relaypolicy.FriendCodeScope,
	operation, policyDigest string, input io.Reader) (relayHostAuthorityHead, error) {
	return planRelayProtectedResetFromHostRows(ctx, scope, operation, policyDigest, input, 6)
}

func planRelayProtectedResetFromHostRows(ctx context.Context, scope relaypolicy.FriendCodeScope,
	operation, policyDigest string, input io.Reader, protocol int) (relayHostAuthorityHead, error) {
	if protocol != 4 && protocol != 5 && protocol != 6 {
		return relayHostAuthorityHead{}, errRelayDenyPolicyWire
	}
	if input == nil || !validHexID(policyDigest, 64) {
		return relayHostAuthorityHead{}, errRelayDenyPolicyWire
	}
	raw, err := io.ReadAll(io.LimitReader(input, relayPreacceptResetPlanMaxBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > relayPreacceptResetPlanMaxBytes {
		return relayHostAuthorityHead{}, errRelayDenyPolicyWire
	}
	var encoded []json.RawMessage
	if json.Unmarshal(raw, &encoded) != nil || encoded == nil || len(encoded) > relayStartupMaxAuthorityRows {
		return relayHostAuthorityHead{}, errRelayDenyPolicyWire
	}
	rows := make([]relayDenyPolicyRow, 0, len(encoded))
	for _, value := range encoded {
		var cells []json.RawMessage
		var row relayDenyPolicyRow
		if json.Unmarshal(value, &cells) != nil || len(cells) != 4 ||
			json.Unmarshal(cells[0], &row.ProfileID) != nil ||
			json.Unmarshal(cells[1], &row.Banned) != nil ||
			json.Unmarshal(cells[2], &row.Revision) != nil ||
			json.Unmarshal(cells[3], &row.ChangedAtMS) != nil {
			return relayHostAuthorityHead{}, errRelayDenyPolicyWire
		}
		rows = append(rows, row)
	}
	digest, err := relayDenyPolicyRowsDigest(rows, relayStartupMaxAuthorityRows)
	if err != nil || digest != policyDigest {
		return relayHostAuthorityHead{}, errRelayDenyPolicyWire
	}
	// The Host writer uses the same canonical array format for its durable
	// digest. Reject alternate bytes even when they decode to the same rows.
	canonical := make([][4]any, 0, len(rows))
	for _, row := range rows {
		canonical = append(canonical, [4]any{row.ProfileID, row.Banned, row.Revision, row.ChangedAtMS})
	}
	want, err := json.Marshal(canonical)
	if err != nil || !bytes.Equal(raw, want) {
		return relayHostAuthorityHead{}, errRelayDenyPolicyWire
	}
	return planRelayDenyPolicyGenesisForProtocol(ctx, scope, operation, digest, rows, protocol)
}
