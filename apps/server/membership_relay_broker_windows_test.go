package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWindowsRelayBrokerBootstrapCanonicalFrame(t *testing.T) {
	metadata := windowsScopedRelayBootstrapFixtureMetadata()
	raw, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	header := make([]byte, relayWindowsBrokerBootstrapHeaderBytes)
	copy(header, relayWindowsBrokerBootstrapMagic)
	binary.BigEndian.PutUint64(header[88:96], 4)
	binary.BigEndian.PutUint16(header[96:98], uint16(len(raw)))
	frame := append(header, raw...)
	if got, err := decodeWindowsRelayScopedBootstrap(frame); err != nil || got != metadata {
		t.Fatalf("canonical V5 frame rejected: %v", err)
	}
	if _, err := decodeWindowsRelayScopedBootstrap(frame[:len(frame)-1]); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("truncated V5 frame accepted: %v", err)
	}
}

func TestWindowsRelayBrokerLeaseBindsExactInstalledVolumeAndOneWriter(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	binding := windowsScopedRelayBootstrapFixtureMetadata().relayHostBinding
	room := filepath.Join(root, "var", "lib", "pawtalk-data", binding.Project)
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	for _, path := range []string{room, control} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	owner := user.User.Sid
	makeDir := func(path, flags string) *os.File {
		t.Helper()
		descriptor, err := windows.SecurityDescriptorFromString("O:" + owner.String() + "D:P(A;" + flags + ";FA;;;" + owner.String() + ")")
		if err != nil {
			t.Fatal(err)
		}
		attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
		if err := windows.CreateDirectory(windows.StringToUTF16Ptr(path), &attributes); err != nil {
			t.Fatal(err)
		}
		file, err := openWindowsRelayPinnedObject(path, true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = file.Close() })
		return file
	}
	key := sha256.Sum256([]byte(binding.RelayID + ":" + binding.Generation + ":" + strings.ToLower(filepath.Base(room))))
	pin := makeDir(filepath.Join(control, "relay-broker-"+hex.EncodeToString(key[:])), "OICI")
	other := makeDir(filepath.Join(control, "wrong-object"), "OICI")
	loose := makeDir(filepath.Join(control, "wrong-dacl"), "")
	for _, n := range []windows.Handle{windows.Handle(other.Fd()), windows.Handle(loose.Fd())} {
		if _, err := openWindowsRelayBrokerLease(root, room, binding, n, owner); !errors.Is(err, errRelayHostObservationDenied) {
			t.Fatalf("wrong broker capability accepted: %v", err)
		}
	}
	handle := windows.Handle(pin.Fd())
	if !windowsRelayCheckpointStageSecurity(handle, owner, root) {
		t.Fatal("test did not create the exact broker DACL")
	}
	lease, err := openWindowsRelayBrokerLease(root, room, binding, handle, owner)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.close()
	anchor := filepath.Join(control, "fixture-anchor.json")
	for _, name := range []string{anchor, anchor + ".next"} {
		if err := os.WriteFile(name, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Rename(anchor+".next", anchor); err != nil {
		t.Fatalf("broker lease prevents Manager from atomically replacing its authority record: %v", err)
	}
	if _, err := openWindowsRelayBrokerLease(root, room, binding, handle, owner); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("second broker writer accepted: %v", err)
	}
	if _, err := openWindowsRelayBrokerLease(root, room+"-restored", binding, handle, owner); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("same handle accepted for changed room: %v", err)
	}
	lease.close()
	reopened, err := openWindowsRelayBrokerLease(root, room, binding, handle, owner)
	if err != nil {
		t.Fatal(err)
	}
	reopened.close()
}
