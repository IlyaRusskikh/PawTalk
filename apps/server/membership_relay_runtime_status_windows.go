package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"log"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

func startInstalledWindowsRelayRuntimeStatus(ctx context.Context, mailbox relayDeviceMailbox, bootstrap *relayWindowsBootstrap,
	owner *windows.SID, borrowed ...relayWindowsHostTransport) func() {
	broker, embedded := mailbox.broker.(*embeddedRelayBroker)
	if !embedded || mailbox.gate == nil || bootstrap == nil || len(borrowed) > 1 {
		return func() {}
	}
	var transport relayWindowsHostTransport
	if len(borrowed) == 1 {
		transport = borrowed[0]
		if transport.name != bootstrap.pipe || transport.host != 0 || transport.service == 0 ||
			transport.owner == nil || owner == nil || !transport.owner.Equals(owner) || !transport.alive() {
			return func() {}
		}
	} else {
		var err error
		transport, err = relayWindowsTransportForProcess(bootstrap.pipe, bootstrap.manager, owner)
		if err != nil {
			return func() {}
		}
	}
	transport.name += ".status"
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer log.Print("DM Relay installed status responder stopped.")
		if len(borrowed) == 0 {
			defer windows.CloseHandle(transport.host)
		}
		ticker := time.NewTicker(75 * time.Millisecond)
		defer ticker.Stop()
		managerUnavailable := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !transport.alive() {
					if !managerUnavailable {
						log.Print("DM Relay installed status responder lost its pinned Manager.")
						managerUnavailable = true
					}
					// A failed SCM query is not proof that the pinned process was
					// replaced, including when this Server opened its own Host
					// handle. Every connection still checks the exact pinned PID
					// and pipe owner before handling a request.
					continue
				}
				managerUnavailable = false
				watch := time.AfterFunc(4*time.Second, func() {
					log.Print("DM Relay installed status responder remains inside a request.")
				})
				answerInstalledWindowsRelayRuntimeStatus(ctx, transport, mailbox, broker)
				watch.Stop()
			}
		}
	}()
	return func() { cancel(); <-done }
}

func answerInstalledWindowsRelayRuntimeStatus(ctx context.Context, transport relayWindowsHostTransport, mailbox relayDeviceMailbox, broker *embeddedRelayBroker) {
	call, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	pipe, err := transport.connect(call)
	if err != nil {
		return
	}
	stream := os.NewFile(uintptr(pipe), transport.name)
	defer stream.Close()
	mode := uint32(windows.PIPE_READMODE_MESSAGE)
	deadline, _ := call.Deadline()
	if !transport.matchesPeer(pipe) || windows.SetNamedPipeHandleState(pipe, &mode, nil, nil) != nil || stream.SetDeadline(deadline) != nil {
		return
	}
	stop := context.AfterFunc(call, func() { _ = stream.SetDeadline(time.Now()) })
	defer stop()
	var challenge [34 + relayGrantInventoryCursorLimit]byte
	length, err := stream.Read(challenge[:])
	if err != nil || call.Err() != nil {
		return
	}
	request := call
	// An operator mutation can include a durable Host PREPARE and FINALIZE.
	// Extend its deadline only after the request arrives; all read-only
	// observations retain the original short deadline.
	if length == relayOperatorCommandBytes && challenge[0] == relayOperatorControlOffer && challenge[33] == 1 {
		log.Print("DM Relay installed status responder received an operator mutation.")
		defer log.Print("DM Relay installed status responder completed an operator mutation request.")
		if !stop() || call.Err() != nil {
			return
		}
		cancel()
		var finish context.CancelFunc
		request, finish = context.WithTimeout(ctx, 8*time.Second)
		defer finish()
		requestDeadline, _ := request.Deadline()
		if stream.SetDeadline(requestDeadline) != nil {
			return
		}
		stopRequest := context.AfterFunc(request, func() { _ = stream.SetDeadline(time.Now()) })
		defer stopRequest()
	}
	head, payload, err := collectRelayPrivateStatusReply(request, mailbox, broker, challenge[:length], func() bool {
		return transport.matchesPeer(pipe)
	})
	if err != nil {
		reason := "internal"
		switch {
		case errors.Is(err, errRelayHostObservationDenied):
			reason = "host-observation"
		case errors.Is(err, errRelayDenyPolicyWire):
			reason = "deny-policy"
		case errors.Is(err, errRelayServerAuthorityMismatch):
			reason = "server-authority"
		case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
			reason = "deadline"
		}
		log.Printf("DM Relay installed status request declined: %s.", reason)
	}
	if err == nil && 72+len(payload) <= relayRuntimeStatusLimit && request.Err() == nil && transport.matchesPeer(pipe) {
		operation, _ := hex.DecodeString(head.Operation) // The attested head already passed canonical validation.
		digest, _ := hex.DecodeString(head.Digest)
		response := binary.BigEndian.AppendUint64(make([]byte, 0, 72+len(payload)), uint64(head.Revision))
		response = append(response, operation...)
		response = append(response, digest...)
		response = append(response, payload...)
		// Keep the room fence released during the socket write.
		_, _ = stream.Write(response)
	}
}
