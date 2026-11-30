package main

import (
	"context"
	"io"
	"os"
	"strconv"
	"time"

	"golang.org/x/sys/windows"
	"pawtalk/server/internal/relaypolicy"
)

const windowsRelayRecoveryVerified = "pawtalk-relay-recovery-verified-v1\n"

// This mode only checks content. Manager owns writer exclusion and decides
// whether to select or activate the candidate. The inherited payload belongs
// to this worker process and is never reopened by name.
func runWindowsRelayRecoveryVerifier(args []string) error {
	if len(args) != 9 {
		return errRelayRecoveredMembershipMismatch
	}
	rawHandle, err := strconv.ParseUint(args[0], 10, strconv.IntSize)
	payload := windows.Handle(rawHandle)
	if err != nil || payload == 0 || payload == windows.InvalidHandle || strconv.FormatUint(rawHandle, 10) != args[0] {
		return errRelayRecoveredMembershipMismatch
	}
	revision, err := strconv.ParseInt(args[5], 10, 64)
	head := relayHostAuthorityHead{Revision: revision, Operation: args[6], Digest: args[7]}
	if err != nil || strconv.FormatInt(revision, 10) != args[5] || !head.valid() || !validHexID(args[8], 64) {
		return errRelayRecoveredMembershipMismatch
	}
	scope := relaypolicy.FriendCodeScope{RelayID: args[3], GenerationID: args[4]}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// Stdin may be a Windows anonymous pipe, whose blocking read does not
	// observe a Go context. On timeout main exits this one-shot process.
	done := make(chan error, 1)
	go func() {
		done <- verifyRecoveredWindowsRelayRoom(ctx, args[1], args[2], payload, scope, head, args[8], os.Stdin)
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-done:
		if err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err = io.WriteString(os.Stdout, windowsRelayRecoveryVerified)
	return err
}
