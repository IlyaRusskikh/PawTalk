//go:build !linux

package main

import (
	"context"
	"io"

	"pawtalk/server/internal/relaypolicy"
)

func verifyRecoveredRelayPayload(context.Context, string, relaypolicy.FriendCodeScope, io.Reader,
	func([]relayAttachmentCheckpointEntry) error,
) error {
	return errRelayAttachmentCheckpointInvalid
}
