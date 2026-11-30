package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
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

func TestRelayCheckpointWireComposeAttemptsEachFreshOfferOnce(t *testing.T) {
	first := relayComposeCheckpointOffer{device: 1, inode: 2, changed: syscall.Timespec{Sec: 3}}
	replacement := relayComposeCheckpointOffer{device: 1, inode: 2, changed: syscall.Timespec{Sec: 4}}
	offers := []relayComposeCheckpointOffer{{}, first, first, {}, first, replacement, first, replacement}
	ticks := make(chan time.Time, len(offers))
	for range offers {
		ticks <- time.Now()
	}
	close(ticks)
	var attempted []relayComposeCheckpointOffer
	watchRelayComposeCheckpointOffers(t.Context(), ticks, func() (relayComposeCheckpointOffer, bool) {
		offer := offers[0]
		offers = offers[1:]
		return offer, offer != (relayComposeCheckpointOffer{})
	}, func(offer relayComposeCheckpointOffer) { attempted = append(attempted, offer) })
	if !slices.Equal(attempted, []relayComposeCheckpointOffer{first, replacement}) {
		t.Fatalf("checkpoint offer attempted more than once: %v", attempted)
	}
}

func TestRelayCheckpointWireComposeKeepsUnqualifiedLaunchDisabled(t *testing.T) {
	t.Setenv(relayComposeCheckpointBinding, strings.Repeat("a", 64))
	stop, err := startStandaloneRelayCheckpoint(t.Context(), relayDeviceMailbox{}, nil)
	if err != nil || stop == nil {
		t.Fatalf("stock launch tried to activate checkpoint work: %v", err)
	}
	stop()
	policy := relayCheckpointWirePolicy{stateBinding: strings.Repeat("b", 64), retainUntilRelease: true}
	if stop, err := startStandaloneRelayCheckpoint(t.Context(), relayDeviceMailbox{}, &policy); stop != nil || !errors.Is(err, errRelayCheckpointWireDenied) {
		t.Fatalf("mismatched installed state opened checkpoint work: %v", err)
	}
}

func TestRelayCheckpointWireComposeQualifiesBeforeProvisioning(t *testing.T) {
	installed := strings.Repeat("a", 64)
	t.Setenv(relayComposeCheckpointBinding, installed)
	policy := relayCheckpointWirePolicy{maxAttachments: 2, maxBrokerBytes: 1 << 20, retainUntilRelease: true,
		requirePaused: func(relayHostBinding) error { return nil }}
	qualified, err := qualifyRelayComposeCheckpointPolicy(t.Context(), policy, 2)
	if err != nil || qualified.stateBinding != installed || policy.stateBinding != "" {
		t.Fatalf("qualified policy did not copy the exact installed binding: %v", err)
	}
	if _, err := qualifyRelayComposeCheckpointPolicy(t.Context(), policy, 3); !errors.Is(err, errRelayCheckpointWireDenied) {
		t.Fatalf("checkpoint accepted an attachment budget beyond its receipt bound: %v", err)
	}
	qualified.stateBinding = strings.Repeat("b", 64)
	if _, err := qualifyRelayComposeCheckpointPolicy(t.Context(), qualified, 2); !errors.Is(err, errRelayCheckpointWireDenied) {
		t.Fatalf("checkpoint accepted a different installed binding: %v", err)
	}
	policy.terminalOnly = true
	if _, err := qualifyRelayComposeCheckpointPolicy(t.Context(), policy, 2); !errors.Is(err, errRelayCheckpointWireDenied) {
		t.Fatalf("Compose accepted the Windows-only retirement command: %v", err)
	}
}

func TestRelayCheckpointWireComposeRejectsChangedOfferBeforeSending(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires a fixture socket with host-root ownership")
	}
	path := filepath.Join(t.TempDir(), "checkpoint.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Chown(path, 0, relayComposeServerID); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	offer, valid := inspectRelayComposeCheckpointOffer(path)
	if !valid {
		t.Fatal("qualified fixture socket was denied")
	}
	transport := relayHostUnixTransport{path: path, peer: relayHostUnixPeer{pid: int32(os.Getpid()), uid: uint32(os.Geteuid()), gid: uint32(os.Getegid())}}
	offer.inode++
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := serveRelayComposeCheckpointOffer(ctx, transport, offer, relayDeviceMailbox{}, nil, relayCheckpointWirePolicy{}); !errors.Is(err, errRelayCheckpointWireDenied) {
		t.Fatalf("wrong offer was not denied: %v", err)
	}
	deadline, _ := ctx.Deadline()
	if err := listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	connection, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if err := connection.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if _, err := readRelayCheckpointFrame(connection, relayCheckpointRequestLimit); err == nil {
		t.Fatal("replacement socket received a challenge")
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
	if os.Geteuid() == 0 {
		if err := os.Chown(path, 0, relayComposeServerID); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0660); err != nil {
			t.Fatal(err)
		}
		offer, valid := inspectRelayComposeCheckpointOffer(path)
		if !valid {
			t.Fatal("qualified checkpoint offer was rejected")
		}
		go func() { done <- serveRelayComposeCheckpointOffer(ctx, transport, offer, mailbox, staging, policy) }()
	} else {
		go func() { done <- serveRelayUnixCheckpoint(ctx, transport, mailbox, staging, policy) }()
	}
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
