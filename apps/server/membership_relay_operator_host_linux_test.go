package main

import (
	"crypto/ed25519"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayOperatorUnixOfferVerifiesPeerAndAppliesExactAssignment(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for protected Compose socket ownership")
	}
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	gate := fixture.gate
	gate.operatorAccess = &relaypolicy.AdmissionPolicy{}
	binding := gate.runtime.hostBinding(gate.project)
	device := publicKeyID(fixture.communityKey.device.Public().(ed25519.PublicKey))
	directory, err := os.MkdirTemp("", "paw-op-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(directory)
	address := &net.UnixAddr{Name: filepath.Join(directory, "status.sock"), Net: "unix"}
	listen, err := net.ListenUnix("unix", address)
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	if err := os.Chown(address.Name, 0, relayComposeServerID); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(address.Name, 0660); err != nil {
		t.Fatal(err)
	}
	offer, ok := inspectRelayComposeCheckpointOffer(address.Name)
	if !ok {
		t.Fatal("operator fixture is not a protected offer")
	}
	exchange := func(command []byte, samePeer bool) ([]byte, error) {
		t.Helper()
		peer := relayHostUnixPeer{pid: int32(os.Getpid()), uid: uint32(os.Geteuid()), gid: uint32(os.Getegid())}
		if !samePeer {
			peer.pid++
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			serveRelayRuntimeStatusOffer(t.Context(), relayHostUnixTransport{path: address.Name, peer: peer}, offer,
				relayDeviceMailbox{gate: gate}, &embeddedRelayBroker{})
		}()
		defer func() { <-done }()
		_ = listen.SetDeadline(time.Now().Add(2 * time.Second))
		conn, err := listen.AcceptUnix()
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if err := writeRelayCheckpointFrame(conn, command[1:33], 32); err != nil {
			return nil, err
		}
		if _, err := conn.Write(append([]byte{command[0]}, command[33:]...)); err != nil {
			return nil, err
		}
		if err := conn.CloseWrite(); err != nil {
			return nil, err
		}
		return readRelayCheckpointFrame(conn, relayRuntimeStatusLimit)
	}
	fixtureHead := fixture.host.confirmed
	show := testRelayHostOperatorCommand(t, binding, fixtureHead, gate.secret, false, 0, 0, strings.Repeat("1", 64), device, "")
	frame, err := exchange(show, true)
	var result relayHostOperatorResult
	if err != nil || len(frame) <= 32 || json.Unmarshal(frame[32:], &result) != nil || result.Binding == "" || result.Changed {
		t.Fatalf("protected Unix assignment read did not return current device: %s (%v)", frame, err)
	}
	set := testRelayHostOperatorCommand(t, binding, fixtureHead, gate.secret, true, relaypolicy.RelayOperatorAuditView,
		0, strings.Repeat("2", 64), device, result.Binding)
	if frame, _ := exchange(set, false); len(frame) != 0 || fixture.host.confirmed != fixtureHead {
		t.Fatal("wrong Unix process changed the operator assignment")
	}
	frame, err = exchange(set, true)
	if err != nil || len(frame) <= 32 || json.Unmarshal(frame[32:], &result) != nil || !result.Changed ||
		result.AssignmentRevision != 1 || result.Scopes != relaypolicy.RelayOperatorAuditView || fixture.host.confirmed.Revision != fixtureHead.Revision+1 {
		t.Fatalf("protected Unix assignment did not confirm only the requested scope: %s (%v)", frame, err)
	}
	if frame, _ := exchange(set, true); len(frame) != 0 || fixture.host.confirmed.Revision != fixtureHead.Revision+1 {
		t.Fatal("replay of old Unix operator command advanced authority")
	}
}
