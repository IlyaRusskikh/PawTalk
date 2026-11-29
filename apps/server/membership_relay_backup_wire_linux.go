package main

import (
	"context"
	"crypto/hmac"
	"os"
	"syscall"
	"time"
)

// A qualified Compose launcher can supply this dedicated socket separately
// from authority.sock. It must still supply the independently held pause.
func serveRelayComposeCheckpoint(ctx context.Context, directory string, mailbox relayDeviceMailbox,
	staging *os.Root, policy relayCheckpointWirePolicy) error {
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
	return serveRelayUnixCheckpoint(ctx, transport, mailbox, staging, policy)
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
