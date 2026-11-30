//go:build !linux

package main

import (
	"context"
	"io"

	"pawtalk/server/internal/relaypolicy"
)

func verifyRecoveredRelayAttachments(context.Context, string, relaypolicy.FriendCodeScope, io.Reader) error {
	return errRelayAttachmentCheckpointInvalid
}
