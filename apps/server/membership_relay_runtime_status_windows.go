package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

func startInstalledWindowsRelayRuntimeStatus(ctx context.Context, mailbox relayDeviceMailbox, bootstrap *relayWindowsBootstrap, owner *windows.SID) func() {
	broker, embedded := mailbox.broker.(*embeddedRelayBroker)
	if !embedded || mailbox.gate == nil {
		return func() {}
	}
	transport, err := relayWindowsTransportForProcess(bootstrap.pipe, bootstrap.manager, owner)
	if err != nil {
		return func() {}
	}
	transport.name += ".status"
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer windows.CloseHandle(transport.host)
		ticker := time.NewTicker(75 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !transport.alive() {
					return
				}
				answerInstalledWindowsRelayRuntimeStatus(ctx, transport, mailbox, broker)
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
	head, payload, err := collectRelayPrivateStatusReply(call, mailbox, broker, challenge[:length], func() bool {
		return transport.matchesPeer(pipe)
	})
	if err == nil && 72+len(payload) <= relayRuntimeStatusLimit && call.Err() == nil && transport.matchesPeer(pipe) {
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
