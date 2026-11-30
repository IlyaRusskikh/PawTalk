package main

import (
	"bufio"
	"context"
	"crypto/hmac"
	"io"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"
)

const relayComposeCheckpointStage = "/run/pawtalk/relay-checkpoint-stage"

// A qualified Compose launcher can supply this dedicated socket separately
// from authority.sock. It must still supply the independently held pause.
func serveRelayComposeCheckpoint(ctx context.Context, directory string, mailbox relayDeviceMailbox,
	policy relayCheckpointWirePolicy) error {
	if mailbox.gate == nil || mailbox.gate.secret == [32]byte{} {
		return errRelayCheckpointWireDenied
	}
	dir, err := openRelayComposeHostDirectory(directory)
	if err != nil {
		return errRelayCheckpointWireDenied
	}
	defer syscall.Close(dir)
	transport, secret, err := relayComposeHostEndpoint(dir, relayCheckpointSocket)
	defer clear(secret[:])
	if err != nil || !hmac.Equal(secret[:], mailbox.gate.secret[:]) {
		return errRelayCheckpointWireDenied
	}
	staging, err := openRelayComposeCheckpointStage()
	if err != nil {
		return err
	}
	defer staging.Close()
	return serveRelayUnixCheckpoint(ctx, transport, mailbox, staging, policy)
}

func openRelayComposeCheckpointStage() (*os.Root, error) {
	if os.Geteuid() != relayComposeServerID || os.Getegid() != relayComposeServerID {
		return nil, errRelayCheckpointWireDenied
	}
	mounts, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, errRelayCheckpointWireDenied
	}
	defer mounts.Close()
	if !relayComposeHasCheckpointStage(mounts) {
		return nil, errRelayCheckpointWireDenied
	}
	root, err := os.OpenRoot(relayComposeCheckpointStage)
	if err != nil {
		return nil, errRelayCheckpointWireDenied
	}
	if checkRelaySQLiteCheckpointDirectory(root) == nil {
		info, err := root.Stat(".")
		if err == nil {
			stat, ok := info.Sys().(*syscall.Stat_t)
			if ok && stat.Uid == relayComposeServerID && stat.Gid == relayComposeServerID && stat.Mode == syscall.S_IFDIR|0700 {
				return root, nil
			}
		}
	}
	_ = root.Close()
	return nil, errRelayCheckpointWireDenied
}

func relayComposeHasCheckpointStage(mounts io.Reader) bool {
	found := false
	scanner := bufio.NewScanner(mounts)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 6 || fields[4] != relayComposeCheckpointStage {
			continue
		}
		options := strings.Split(fields[5], ",")
		if found || !slices.Contains(options, "rw") || slices.Contains(options, "ro") {
			return false
		}
		found = true
	}
	return found && scanner.Err() == nil
}

func serveRelayUnixCheckpoint(ctx context.Context, transport relayHostUnixTransport, mailbox relayDeviceMailbox,
	staging *os.Root, policy relayCheckpointWirePolicy) error {
	ctx, cancel := context.WithTimeout(ctx, relayHostObservationMaxMillis*time.Millisecond)
	defer cancel()
	connection, err := transport.open(ctx)
	if err != nil {
		return errRelayCheckpointWireDenied
	}
	defer connection.Close()
	return serveRelayCheckpointCapture(ctx, connection, mailbox, staging, policy)
}
