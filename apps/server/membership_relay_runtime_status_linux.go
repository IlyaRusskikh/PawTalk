package main

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"io"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

const relayRuntimeStatusSocket = "runtime-status.sock"

// The qualified embedded owner may answer a local, one-shot offer. This
// watcher never creates a Server listener or triggers a checkpoint.
func startStandaloneRelayRuntimeStatus(ctx context.Context, mailbox relayDeviceMailbox, configured *relayCheckpointWirePolicy) func() {
	broker, embedded := mailbox.broker.(*embeddedRelayBroker)
	if !embedded || configured == nil || mailbox.gate == nil {
		return func() {}
	}
	dir, err := openRelayComposeHostDirectory(relayComposeAuthorityDirectory)
	if err != nil {
		return func() {}
	}
	secret, err := readRelayComposeHostKey(dir)
	defer clear(secret[:])
	if err != nil || !hmac.Equal(secret[:], mailbox.gate.secret[:]) {
		_ = syscall.Close(dir)
		return func() {}
	}
	endpoint := filepath.Join("/proc/self/fd", strconv.Itoa(dir), relayRuntimeStatusSocket)
	transport := relayHostUnixTransport{path: endpoint, composeHost: true}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer syscall.Close(dir)
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		var last relayComposeCheckpointOffer
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				offer, valid := inspectRelayComposeCheckpointOffer(endpoint)
				if valid && offer != last && ctx.Err() == nil {
					last = offer
					serveRelayRuntimeStatusOffer(ctx, transport, offer, mailbox, broker)
				}
			}
		}
	}()
	return func() { cancel(); <-done }
}

func serveRelayRuntimeStatusOffer(ctx context.Context, transport relayHostUnixTransport, offer relayComposeCheckpointOffer,
	mailbox relayDeviceMailbox, broker *embeddedRelayBroker) {
	ctx, cancel := context.WithTimeout(ctx, relayHostObservationMaxMillis*time.Millisecond)
	defer cancel()
	connection, err := transport.open(ctx)
	if err != nil {
		return
	}
	defer connection.Close()
	stop := context.AfterFunc(ctx, func() { _ = connection.SetDeadline(time.Now()) })
	defer stop()
	nonce, err := readRelayCheckpointFrame(connection, 32)
	if _, valid := relayRuntimeStatusOffer(nonce); err != nil || !valid {
		return
	}
	// The legacy worker consumes a single unexpected trailing byte before
	// closing. A newer Manager can therefore offer the extension with that
	// byte and still detect a clean legacy refusal.
	var trailing [1]byte
	n, err := connection.Read(trailing[:])
	disk := n == 1 && trailing[0] == relayRuntimeStatusDiskOffer
	if disk {
		nonce = append([]byte{relayRuntimeStatusDiskOffer}, nonce...)
		n, err = connection.Read(trailing[:])
	}
	if n != 0 || err != io.EOF {
		return
	}
	if current, valid := inspectRelayComposeCheckpointOffer(transport.path); !valid || current != offer {
		return
	}
	var response []byte
	sample, cancelSample := context.WithTimeout(ctx, relayRuntimeStatusSampleLimit)
	err = collectRelayRuntimeStatus(sample, mailbox, broker, func(held context.Context, observation verifiedRelayHostObservation, snapshot relayRuntimeStatus) error {
		if current, valid := inspectRelayComposeCheckpointOffer(transport.path); !valid || current != offer || held.Err() != nil {
			return errRelayHostObservationDenied
		}
		if !disk {
			snapshot.Disk = nil
		}
		raw, err := json.Marshal(snapshot)
		if err != nil {
			return err
		}
		gate := mailbox.gate
		mac, err := relayRuntimeStatusMAC(gate.secret, gate.runtime.hostBinding(gate.project), observation.head, nonce, raw)
		if err != nil {
			return err
		}
		response = append(mac, raw...)
		return nil
	})
	cancelSample()
	if err != nil {
		return
	}
	// Manager rechecks the attested head after receipt. The room fence is
	// released before any socket write so a slow reader cannot hold it.
	_ = writeRelayCheckpointFrame(connection, response, relayRuntimeStatusLimit)
}
