package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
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
	testRelayMailboxClientHTTPS(t, false, "", nativeRelayElectron(t))
}

func TestRelayFirstContactElectronNativeHTTPS(t *testing.T) {
	testRelayMailboxClientHTTPS(t, true, "", nativeRelayElectron(t))
}

func TestRelayBilateralConsentElectronNativeHTTPS(t *testing.T) {
	testRelayMailboxClientHTTPSWithConsent(t, true, "", nativeRelayElectron(t), true, "", "")
}

func TestRelayFirstAcceptedSelectionRestrictionsElectronNativeHTTPS(t *testing.T) {
	electron := nativeRelayElectron(t)
	for _, mode := range []string{"opt-out", "removed"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("PAWTALK_TEST_FIRST_ACCEPTED_RELAY_MODE", mode)
			testRelayMailboxClientHTTPS(t, true, "", electron)
		})
	}
}

func TestRelayConsentRevocationElectronNativeHTTPS(t *testing.T) {
	testRelayMailboxClientHTTPSWithConsent(t, true, "", nativeRelayElectron(t), true, "relationship", "")
}

func TestRelaySelectionRevocationElectronNativeHTTPS(t *testing.T) {
	testRelayMailboxClientHTTPSWithConsent(t, true, "", nativeRelayElectron(t), true, "selection", "")
}

func TestRelayFriendsHistoryElectronNativeHTTPS(t *testing.T) {
	testRelayMailboxClientHTTPSWithConsent(t, true, "", nativeRelayElectron(t), true, "", "live")
}

func TestRelayCombinedBrokerFirstContactElectronNativeHTTPS(t *testing.T) {
	testRelayMailboxClientHTTPSWithConsent(t, true, "", nativeRelayElectron(t), true, "", "embedded-live")
}

func TestRelayFriendsProfileElectronNativeHTTPS(t *testing.T) {
	electron := nativeRelayElectron(t)
	for _, mode := range []string{"profile", "profile-incomplete"} {
		t.Run(mode, func(t *testing.T) {
			testRelayMailboxClientHTTPSWithConsent(t, true, "", electron, true, "", mode)
		})
	}
}

func TestRelayFriendsHistoryRecoveryElectronNativeHTTPS(t *testing.T) {
	testRelayMailboxClientHTTPSWithConsent(t, true, "", nativeRelayElectron(t), true, "", "recover")
}

func TestRelayFriendsAttachmentElectronNativeHTTPS(t *testing.T) {
	testRelayMailboxClientHTTPSWithConsent(t, true, "", nativeRelayElectron(t), true, "", "attachments")
}

func TestRelayFriendsAttachmentRecoveryElectronNativeHTTPS(t *testing.T) {
	testRelayMailboxClientHTTPSWithConsent(t, true, "", nativeRelayElectron(t), true, "", "attachments-recovery")
}

func TestRelayFriendsInteractiveElectronNativeHTTPS(t *testing.T) {
	testRelayMailboxClientHTTPSWithConsent(t, true, "", nativeRelayElectron(t), true, "", "interactive")
}

func TestRelayFriendsInteractiveSiblingPreconditionsElectronNativeHTTPS(t *testing.T) {
	t.Setenv("PAWTALK_QUALIFY_FIRST_CONTACT_OWN_BOOTSTRAP", "1")
	t.Setenv("PAWTALK_QUALIFY_FIRST_CONTACT_COMPOSITION", "1")
	t.Setenv("PAWTALK_QUALIFY_POST_ACCEPT_CANDIDATE", "1")
	t.Setenv("PAWTALK_QUALIFY_POST_ACCEPT_SIBLING", "1")
	t.Setenv("PAWTALK_QUALIFY_INTERACTIVE_SIBLING", "1")
	testRelayMailboxClientHTTPSWithConsent(t, true, "", nativeRelayElectron(t), true, "", "interactive-sibling")
}

func TestRelayFriendsLifecycleElectronNativeHTTPS(t *testing.T) {
	electron := nativeRelayElectron(t)
	t.Setenv("PAWTALK_QUALIFY_LIFECYCLE_FRESHNESS", "1")
	testRelayMailboxClientHTTPSWithConsent(t, true, "", electron, true, "", "interactive")
}

func TestRelayFriendsOriginalProofStagingElectronNativeHTTPS(t *testing.T) {
	t.Setenv("PAWTALK_QUALIFY_FIRST_CONTACT_OWN_BOOTSTRAP", "1")
	t.Setenv("PAWTALK_QUALIFY_FIRST_CONTACT_COMPOSITION", "1")
	testRelayMailboxClientHTTPSWithConsent(t, true, "", nativeRelayElectron(t), true, "", "embedded-live")
}

func TestRelayFriendsPostAcceptCandidateElectronNativeHTTPS(t *testing.T) {
	t.Setenv("PAWTALK_QUALIFY_FIRST_CONTACT_OWN_BOOTSTRAP", "1")
	t.Setenv("PAWTALK_QUALIFY_FIRST_CONTACT_COMPOSITION", "1")
	t.Setenv("PAWTALK_QUALIFY_POST_ACCEPT_CANDIDATE", "1")
	testRelayMailboxClientHTTPSWithConsent(t, true, "", nativeRelayElectron(t), true, "", "embedded-live")
}

func TestRelayFriendsPostAcceptSiblingElectronNativeHTTPS(t *testing.T) {
	t.Setenv("PAWTALK_QUALIFY_FIRST_CONTACT_OWN_BOOTSTRAP", "1")
	t.Setenv("PAWTALK_QUALIFY_FIRST_CONTACT_COMPOSITION", "1")
	t.Setenv("PAWTALK_QUALIFY_POST_ACCEPT_CANDIDATE", "1")
	t.Setenv("PAWTALK_QUALIFY_POST_ACCEPT_SIBLING", "1")
	testRelayMailboxClientHTTPSWithConsent(t, true, "", nativeRelayElectron(t), true, "", "embedded-live")
}

func TestRelayFriendsPostBlockClosureElectronNativeHTTPS(t *testing.T) {
	electron := nativeRelayElectron(t)
	t.Setenv("PAWTALK_QUALIFY_PEER_CLOSURE", "1")
	testRelayMailboxClientHTTPSWithConsent(t, true, "", electron, true, "block", "closure")
}

// Installed by the Windows fixture alongside the real attachment directory lease.
var newNativeRelayAttachmentMailbox func(*testing.T, *relayAuthorityGate) *relayAttachmentMailbox

func nativeRelayElectron(t *testing.T) string {
	t.Helper()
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
	return electron
}

type relaySignalQualificationBroker interface {
	relaypolicy.FriendRequestBroker
	relaypolicy.FriendRequestBrokerReader
	verifiedPackets(context.Context) (map[string]string, error)
}

var newRelaySignalQualificationBroker = func(t *testing.T, ctx context.Context) relaySignalQualificationBroker {
	return &relaySignalElectronTestBroker{slots: make(map[string]*relayFriendRequestTestBroker)}
}

type relaySignalElectronResult struct {
	PID                    int    `json:"pid"`
	CiphertextDigest       string `json:"ciphertextDigest"`
	EncryptedReceiptDigest string `json:"encryptedReceiptDigest"`
}

type relaySignalElectronCheckpoint struct {
	relaySignalElectronResult
	MessageID string `json:"messageId"`
	Sequence  string `json:"sequence"`
}

func runRelaySignalElectronNativeHTTPS(t *testing.T, ctx context.Context, electron string, broker relaySignalQualificationBroker, fixture map[string]any) {
	t.Helper()
	script, err := filepath.Abs(filepath.Join("..", "client", "windows", "tests", "dm-signal-relay-native.cjs"))
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	// Feed the same random storage keys to each child via its private stdin.
	// The only shared files are the encrypted DM databases and the test profile.
	for _, field := range []string{"senderStorageKey", "recipientStorageKey"} {
		var key [32]byte
		if _, err := rand.Read(key[:]); err != nil {
			t.Fatal(err)
		}
		fixture[field] = b64.EncodeToString(key[:])
		clear(key[:])
	}
	child := func(phase string, diagnostics *bytes.Buffer) (*exec.Cmd, []byte) {
		fixture["phase"] = phase
		input, err := json.Marshal(fixture)
		if err != nil {
			t.Fatal(err)
		}
		command := exec.CommandContext(ctx, electron, script)
		command.WaitDelay = 3 * time.Second
		hideWindow(command)
		command.Env = append(os.Environ(), "PAWTALK_TEST_SIGNAL_RELAY_DIRECTORY="+directory)
		command.Stdin = bytes.NewReader(input)
		command.Stderr = diagnostics
		return command, input
	}
	var checkpointDiagnostics bytes.Buffer
	checkpointChild, checkpointInput := child("checkpoint", &checkpointDiagnostics)
	defer clear(checkpointInput)
	checkpoint := readRelaySignalElectronCheckpoint(t, checkpointChild, &checkpointDiagnostics)
	clear(checkpointInput)
	before, err := broker.verifiedPackets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != 3 || countRelayPacketDigest(before, checkpoint.CiphertextDigest) != 1 ||
		countRelayPacketDigest(before, checkpoint.EncryptedReceiptDigest) != 0 {
		t.Fatalf("checkpoint must leave one pending ciphertext and no published receipt: count=%d", len(before))
	}
	if broker, ok := broker.(interface{ restart(context.Context) error }); ok {
		if err := broker.restart(ctx); err != nil {
			t.Fatalf("qualification broker restart: %v", err)
		}
	}
	fixture["checkpoint"] = checkpoint
	var resumedDiagnostics bytes.Buffer
	resumedChild, resumedInput := child("resume", &resumedDiagnostics)
	output, err := resumedChild.Output()
	clear(resumedInput)
	if err != nil {
		t.Fatalf("restarted Electron could not recover the Signal transfer: %v\n%s\n%s", err, output, resumedDiagnostics.String())
	}
	var result relaySignalElectronResult
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf("restarted Electron qualification receipt: %v\n%s", err, output)
	}
	if result.PID != resumedChild.Process.Pid || result.PID == checkpoint.PID ||
		result.CiphertextDigest != checkpoint.CiphertextDigest || result.EncryptedReceiptDigest != checkpoint.EncryptedReceiptDigest {
		t.Fatal("a distinct Electron process must resume the exact ciphertext and encrypted receipt saved before termination")
	}
	packets, err := broker.verifiedPackets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(packets) != 4 || countRelayPacketDigest(packets, result.CiphertextDigest) != 1 ||
		countRelayPacketDigest(packets, result.EncryptedReceiptDigest) != 1 {
		t.Fatalf("qualification did not observe the original packets and one new receipt: count=%d", len(packets))
	}
	for key, digest := range before {
		if packets[key] != digest {
			t.Fatal("restart changed a previously stored broker packet")
		}
	}
	t.Log("forced Electron restart after recipient commit: exact retransmit, one history row and the stored encrypted receipt verified")
}

func countRelayPacketDigest(packets map[string]string, expected string) int {
	count := 0
	for _, digest := range packets {
		if digest == expected {
			count++
		}
	}
	return count
}

func readRelaySignalElectronCheckpoint(t *testing.T, command *exec.Cmd, diagnostics *bytes.Buffer) relaySignalElectronCheckpoint {
	t.Helper()
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 1024), 4096)
	var checkpoint relaySignalElectronCheckpoint
	var observed bool
	var checkpointErr error
	for scanner.Scan() {
		if len(bytes.TrimSpace(scanner.Bytes())) == 0 {
			continue
		}
		observed = true
		checkpointErr = json.Unmarshal(scanner.Bytes(), &checkpoint)
		break
	}
	sequence, sequenceErr := strconv.ParseUint(checkpoint.Sequence, 10, 64)
	valid := sequenceErr == nil && sequence != 0 && checkpoint.PID == command.Process.Pid &&
		validHexID(checkpoint.MessageID, 64) && validHexID(checkpoint.CiphertextDigest, 64) &&
		validHexID(checkpoint.EncryptedReceiptDigest, 64) && checkpoint.CiphertextDigest != checkpoint.EncryptedReceiptDigest
	// Kill only the process owned by this command; externally reported PIDs
	// are evidence for the checkpoint, never a termination target.
	killErr := command.Process.Kill()
	waitErr := command.Wait()
	if !observed {
		t.Fatalf("Electron did not reach the committed receive checkpoint: scan=%v exit=%v\n%s", scanner.Err(), waitErr, diagnostics.String())
	}
	var killed *exec.ExitError
	if killErr != nil || !errors.As(waitErr, &killed) {
		t.Fatalf("checkpoint Electron was not terminated by the test: kill=%v exit=%v\n%s", killErr, waitErr, diagnostics.String())
	}
	if checkpointErr != nil {
		t.Fatalf("Electron checkpoint receipt: %v\n%s", checkpointErr, diagnostics.String())
	}
	if !valid {
		t.Fatal("invalid Electron committed receive checkpoint")
	}
	return checkpoint
}

// Reuse the shared synthetic broker slot contract for the four actual Signal
// packets. This fixture leaves JetStream and live host installation out of scope.
type relaySignalElectronTestBroker struct {
	mu    sync.Mutex
	slots map[string]*relayFriendRequestTestBroker
}

func (broker *relaySignalElectronTestBroker) verifiedPackets(_ context.Context) (map[string]string, error) {
	broker.mu.Lock()
	defer broker.mu.Unlock()
	packets := make(map[string]string, len(broker.slots))
	for key, slot := range broker.slots {
		computed := sha256.Sum256(slot.bytes)
		if slot.record == nil || slot.record.CiphertextDigest != computed ||
			bytes.Contains(slot.bytes, []byte("Qualification established Whisper")) {
			return nil, errors.New("Relay observed an invalid ciphertext payload")
		}
		packets[key] = hex.EncodeToString(computed[:])
	}
	return packets, nil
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
