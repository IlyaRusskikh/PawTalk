package main

import (
	"context"
	"database/sql"
	"errors"
)

// observeCommunityDisclosureHeld is the Server half of Host observation. The
// caller holds the one immediate SQLite writer transaction until the proof
// response is handed off. A pinned, trusted Server computes the exact head
// from this same transaction; the Host callback authenticates the Server
// runtime and compares its independent CLEAN anchor. The callback must not
// open another SQLite writer while this transaction is held.
func observeCommunityDisclosureHeld(ctx context.Context, tx *sql.Tx,
	scope relayCommunityAuthorityScope, requestDigest, proofNonce string,
	observe func(context.Context, relayCommunityAuthorityHead, string, string) error,
) (relayCommunityAuthorityHead, error) {
	var denied relayCommunityAuthorityHead
	if tx == nil || !scope.valid() || !validHexID(requestDigest, 64) ||
		!validHexID(proofNonce, 64) || observe == nil {
		return denied, errCommunityDisclosureHead
	}
	head, err := readCommunityDisclosureHead(ctx, tx, scope, true)
	if err != nil {
		return denied, errors.Join(errCommunityDisclosureHead, err)
	}
	if err := observe(ctx, head, requestDigest, proofNonce); err != nil {
		return denied, errors.Join(errCommunityDisclosureHead, err)
	}
	if err := ctx.Err(); err != nil {
		return denied, errors.Join(errCommunityDisclosureHead, err)
	}
	return head, nil
}
