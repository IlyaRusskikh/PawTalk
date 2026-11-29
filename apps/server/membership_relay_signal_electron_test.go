package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// From apps/server on Windows x64, set these absolute paths before running
// go test -count=1 -v -run '^TestRelaySignalElectronNativeHTTPS$' .
// PAWTALK_TEST_SIGNAL_RELAY_ELECTRON points to Electron 45.2.1's electron.exe.
// PAWTALK_TEST_LIBSIGNAL_PACKAGE points to the qualified libsignal 0.108.7 package directory.
// PAWTALK_TEST_DM_STORAGE_NATIVE points to a qualified PawTalk SQLCipher .node addon.
// This opt-in fixture exercises the real HTTP mailbox with an in-memory broker.
func TestRelaySignalElectronNativeHTTPS(t *testing.T) {
	electron := os.Getenv("PAWTALK_TEST_SIGNAL_RELAY_ELECTRON")
	if electron == "" {
		t.Skip("Set PAWTALK_TEST_SIGNAL_RELAY_ELECTRON to opt in to the native Windows Relay qualification")
	}
	if runtime.GOOS != "windows" || runtime.GOARCH != "amd64" {
		t.Fatal("Native Signal Relay qualification targets Windows x64")
	}
	for _, key := range []string{"PAWTALK_TEST_SIGNAL_RELAY_ELECTRON", "PAWTALK_TEST_LIBSIGNAL_PACKAGE", "PAWTALK_TEST_DM_STORAGE_NATIVE"} {
		location := os.Getenv(key)
		if !filepath.IsAbs(location) {
			t.Fatalf("%s requires an absolute path", key)
		}
		if _, err := os.Stat(location); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
	}
	testRelayMailboxClientHTTPS(t, false, "", electron)
}

func runRelaySignalElectronNativeHTTPS(t *testing.T, ctx context.Context, electron string, broker *relaySignalElectronTestBroker, fixture map[string]any) {
	t.Helper()
	input, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs(filepath.Join("..", "client", "windows", "tests", "dm-signal-relay-native.cjs"))
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, electron, script)
	hideWindow(command)
	command.Env = append(os.Environ(), "PAWTALK_TEST_SIGNAL_RELAY_DIRECTORY="+t.TempDir())
	command.Stdin = bytes.NewReader(input)
	var diagnostics bytes.Buffer
	command.Stderr = &diagnostics
	output, err := command.Output()
	if err != nil {
		t.Fatalf("Windows Electron Signal over Relay HTTPS: %v\n%s\n%s", err, output, diagnostics.String())
	}
	var result struct {
		CiphertextDigest       string `json:"ciphertextDigest"`
		EncryptedReceiptDigest string `json:"encryptedReceiptDigest"`
	}
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf("Electron qualification receipt: %v\n%s", err, output)
	}
	broker.mu.Lock()
	defer broker.mu.Unlock()
	digests := make(map[string]bool)
	for _, slot := range broker.slots {
		computed := sha256.Sum256(slot.bytes)
		if slot.record == nil || slot.record.CiphertextDigest != computed ||
			bytes.Contains(slot.bytes, []byte("Qualification established Whisper")) {
			t.Fatal("Relay observed an invalid ciphertext payload")
		}
		digests[hex.EncodeToString(computed[:])] = true
	}
	if len(digests) != 4 || !digests[result.CiphertextDigest] || !digests[result.EncryptedReceiptDigest] {
		t.Fatalf("qualification did not observe exactly four distinct broker packets: count=%d", len(digests))
	}
	t.Log("Windows Electron native libsignal + native SQLCipher + pinned Go Relay: durable Whisper and authenticated receipt verified")
}

// Reuse the shared synthetic broker slot contract for the four actual Signal
// packets. This fixture leaves JetStream and live host installation out of scope.
type relaySignalElectronTestBroker struct {
	mu    sync.Mutex
	slots map[string]*relayFriendRequestTestBroker
}

func (broker *relaySignalElectronTestBroker) Lookup(ctx context.Context, key string) (*relaypolicy.BrokerFriendRequest, error) {
	broker.mu.Lock()
	defer broker.mu.Unlock()
	if slot := broker.slots[key]; slot != nil {
		return slot.Lookup(ctx, key)
	}
	return nil, nil
}

func (broker *relaySignalElectronTestBroker) PutIfAbsent(ctx context.Context, key string, ciphertext []byte, expires time.Time) error {
	broker.mu.Lock()
	defer broker.mu.Unlock()
	if broker.slots[key] != nil {
		return errors.New("unexpected duplicate broker publication")
	}
	slot := &relayFriendRequestTestBroker{}
	if err := slot.PutIfAbsent(ctx, key, ciphertext, expires); err != nil {
		return err
	}
	slot.record.Sequence += uint64(len(broker.slots))
	broker.slots[key] = slot
	return nil
}

func (broker *relaySignalElectronTestBroker) Get(ctx context.Context, key string, sequence uint64, maxBytes int64) (*relaypolicy.FriendRequestBrokerDelivery, error) {
	broker.mu.Lock()
	defer broker.mu.Unlock()
	if slot := broker.slots[key]; slot != nil {
		return slot.Get(ctx, key, sequence, maxBytes)
	}
	return nil, errors.New("unknown qualification broker slot")
}
