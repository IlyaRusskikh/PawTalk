//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The Go Relay serves both ordinary mailbox authentication and the private
// typing lane. The Client fixture uses independent native SQLCipher profiles.
// This does not open the production typing gate or replace installed testing.
func TestRelayTypingNativeTwoProfilesPinnedGoHTTPS(t *testing.T) {
	electron := nativeRelayElectron(t)
	testRelayMailboxClientHTTPSWithConsent(t, false, "", electron, false, "", "typing")
}

func runRelayTypingElectronNativeHTTPS(t *testing.T, ctx context.Context, electron string, fixture map[string]any) {
	t.Helper()
	for _, name := range []string{"senderStorageKey", "recipientStorageKey"} {
		var secret [32]byte
		if _, err := rand.Read(secret[:]); err != nil {
			t.Fatal(err)
		}
		fixture[name] = base64.StdEncoding.EncodeToString(secret[:])
		clear(secret[:])
	}
	input, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(input)
	script, err := filepath.Abs(filepath.Join("..", "client", "windows", "tests", "dm-typing-go-native.cjs"))
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, electron, script)
	hideWindow(command)
	command.Env = append(os.Environ(), "PAWTALK_TEST_SIGNAL_RELAY_DIRECTORY="+t.TempDir())
	command.Stdin = bytes.NewReader(input)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("native Go Relay typing fixture failed: %v\n%s", err, output)
	}
	var result struct {
		Profiles              int  `json:"profiles"`
		PulseDelivered        bool `json:"pulseDelivered"`
		OrdinaryIntact        bool `json:"ordinaryIntact"`
		Reopened              bool `json:"reopened"`
		HostileReplyLost      bool `json:"hostileReplyLost"`
		DurableBudget         bool `json:"durableBudget"`
		ProcessKilled         bool `json:"processKilled"`
		PostRestartPulse      bool `json:"postRestartPulse"`
		PhysicalStorageOpaque bool `json:"physicalStorageOpaque"`
	}
	if json.Unmarshal(bytes.TrimSpace(output), &result) != nil || result.Profiles != 2 ||
		!result.PulseDelivered || !result.OrdinaryIntact || !result.Reopened ||
		!result.HostileReplyLost || !result.DurableBudget || !result.ProcessKilled || !result.PostRestartPulse ||
		!result.PhysicalStorageOpaque {
		t.Fatalf("native Go Relay typing receipt incomplete: %s", output)
	}
}
