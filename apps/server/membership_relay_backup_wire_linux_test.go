package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRelayCheckpointWireComposeRequiresDedicatedWritableMount(t *testing.T) {
	const authority = "72 51 0:3 /run /run/pawtalk/relay-authority ro,nosuid - tmpfs tmpfs rw"
	const stage = "73 51 0:4 /stage " + relayComposeCheckpointStage + " rw,nosuid - tmpfs tmpfs rw"
	for _, test := range []struct {
		listing string
		want    bool
	}{
		{authority + "\n" + stage, true},
		{authority, false},
		{authority + "\n" + strings.Replace(stage, " rw,nosuid", " ro,nosuid", 1), false},
		{authority + "\n" + strings.Replace(stage, relayComposeCheckpointStage, relayComposeCheckpointStage+"-other", 1), false},
		{authority + "\n" + stage + "\n" + stage, false},
	} {
		if got := relayComposeHasCheckpointStage(strings.NewReader(test.listing)); got != test.want {
			t.Fatalf("checkpoint mount admission=%t, want %t for %q", got, test.want, test.listing)
		}
	}
}

func TestRelayCheckpointWireComposeOpensQualifiedLiveMount(t *testing.T) {
	if os.Getenv("PAWTALK_TEST_RELAY_CHECKPOINT_MOUNT") != "1" {
		t.Skip("requires an isolated test mount and the Relay Server UID")
	}
	root, err := openRelayComposeCheckpointStage()
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := root.Mkdir("mount-fixture", 0700); err != nil {
		t.Fatal(err)
	}
	if err := root.Remove("mount-fixture"); err != nil {
		t.Fatal(err)
	}
}

func TestRelayCheckpointWireUnixPinsPeerBeforeSendingChallenge(t *testing.T) {
	fixture, mailbox, _, expected, staging := testRelayAggregateCheckpoint(t)
	path := filepath.Join(t.TempDir(), "checkpoint.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	transport := relayHostUnixTransport{path: path, peer: relayHostUnixPeer{pid: int32(os.Getpid()), uid: uint32(os.Geteuid()), gid: uint32(os.Getegid())}}
	policy := relayCheckpointWirePolicy{stateBinding: expected.StateBinding, maxBrokerBytes: 1024, maxAttachments: 2,
		requirePaused: func(binding relayHostBinding) error {
			if binding != expected.Binding {
				return errRelayCheckpointWireDenied
			}
			return nil
		}}
	wrong := transport
	wrong.peer.pid++
	if err := serveRelayUnixCheckpoint(ctx, wrong, mailbox, staging, policy); !errors.Is(err, errRelayCheckpointWireDenied) {
		t.Fatalf("wrong peer was not denied: %v", err)
	}
	rejected, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	if err := rejected.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if _, err := readRelayCheckpointFrame(rejected, relayCheckpointRequestLimit); err == nil {
		t.Fatal("a challenge was exposed to the wrong manager")
	}
	_ = rejected.Close()
	done := make(chan error, 1)
	go func() { done <- serveRelayUnixCheckpoint(ctx, transport, mailbox, staging, policy) }()
	channel, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	if err := channel.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	request := testCheckpointWireRequest(t, channel, fixture.gate.secret, expected, false)
	mac, err := request.mac(fixture.gate.secret)
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(mac)
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRelayCheckpointFrame(channel, body, relayCheckpointRequestLimit); err != nil {
		t.Fatal(err)
	}
	limit, _ := relayCheckpointReplyLimit(2)
	reply, err := readRelayCheckpointFrame(channel, limit)
	if err != nil || len(reply) <= relayCheckpointReplyMACSize {
		t.Fatalf("expected checkpoint receipt through pinned Unix socket: %v", err)
	}
	var receipt relayAggregateCheckpoint
	if err := json.Unmarshal(reply[relayCheckpointReplyMACSize:], &receipt); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := verifyAggregateRelayCheckpoint(ctx, staging, expected, receipt, fixture.gate.secret, 1024); err != nil {
		t.Fatal(err)
	}
}
