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
	"runtime"
	"testing"
)

// The Go Relay serves both ordinary mailbox authentication and the private
// typing lane. The Client fixture uses independent native SQLCipher profiles.
// This does not open the production typing gate or replace installed testing.
func TestRelayTypingNativeTwoProfilesPinnedGoHTTPS(t *testing.T) {
	electron := nativeTypingRelayElectron(t)
	testRelayMailboxClientHTTPSWithConsent(t, false, "", electron, false, "", "typing")
}

func nativeTypingRelayElectron(t *testing.T) string {
	t.Helper()
	if os.Getenv("PAWTALK_INSTALLED_QA_FIXTURE") != "1" {
		return nativeRelayElectron(t)
	}
	electron := os.Getenv("PAWTALK_TEST_SIGNAL_RELAY_ELECTRON")
	if runtime.GOOS != "windows" || runtime.GOARCH != "amd64" || !filepath.IsAbs(electron) {
		t.Fatal("Installed typing qualification requires Windows x64 Electron")
	}
	for _, key := range []string{"PAWTALK_TEST_SIGNAL_RELAY_ELECTRON", "PAWTALK_TEST_DM_STORAGE_NATIVE"} {
		location := os.Getenv(key)
		if !filepath.IsAbs(location) {
			t.Fatalf("%s requires an absolute path", key)
		}
		if _, err := os.Stat(location); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
	}
	// Go cannot stat inside Electron's ASAR, while the installed Electron can
	// require the pinned JS package there. Bind that virtual path to this exact
	// installed executable and verify the physical archive exists.
	archive := filepath.Join(filepath.Dir(electron), "resources", "app.asar")
	if filepath.Clean(os.Getenv("PAWTALK_TEST_DM_STORAGE_NATIVE")) !=
		filepath.Join(filepath.Dir(electron), "resources", "pawtalk_dm_storage.node") {
		t.Fatal("Installed typing qualification requires its own SQLCipher addon")
	}
	expected := filepath.Join(archive, "node_modules", "@signalapp", "libsignal-client")
	if filepath.Clean(os.Getenv("PAWTALK_TEST_LIBSIGNAL_PACKAGE")) != expected {
		t.Fatal("Installed typing qualification requires its own ASAR libsignal package")
	}
	if info, err := os.Stat(archive); err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		t.Fatalf("Installed typing ASAR unavailable: %v", err)
	}
	return electron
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
		Profiles                    int   `json:"profiles"`
		PulseDelivered              bool  `json:"pulseDelivered"`
		OrdinaryIntact              bool  `json:"ordinaryIntact"`
		Reopened                    bool  `json:"reopened"`
		HostileReplyLost            bool  `json:"hostileReplyLost"`
		DurableBudget               bool  `json:"durableBudget"`
		ProcessKilled               bool  `json:"processKilled"`
		PostRestartPulse            bool  `json:"postRestartPulse"`
		PhysicalStorageOpaque       bool  `json:"physicalStorageOpaque"`
		BudgetExhaustionDurable     bool  `json:"budgetExhaustionDurable"`
		HostilePacketRejected       bool  `json:"hostilePacketRejected"`
		BidirectionalOrdinaryIntact bool  `json:"bidirectionalOrdinaryIntact"`
		StockDriverQualified       bool  `json:"stockDriverQualified"`
		PeakTLSConnections          int   `json:"peakTlsConnections"`
		RSSBeforeBytes              int64 `json:"rssBeforeBytes"`
		RSSAfterBytes               int64 `json:"rssAfterBytes"`
		ElapsedMs                   int64 `json:"elapsedMs"`
	}
	if json.Unmarshal(bytes.TrimSpace(output), &result) != nil || result.Profiles != 2 ||
		!result.PulseDelivered || !result.OrdinaryIntact || !result.Reopened ||
		!result.HostileReplyLost || !result.DurableBudget || !result.ProcessKilled || !result.PostRestartPulse ||
		!result.PhysicalStorageOpaque || !result.BudgetExhaustionDurable ||
		!result.HostilePacketRejected || !result.BidirectionalOrdinaryIntact || !result.StockDriverQualified ||
		result.PeakTLSConnections < 2 || result.PeakTLSConnections > 4 ||
		result.RSSBeforeBytes <= 0 || result.RSSAfterBytes <= 0 || result.ElapsedMs <= 0 {
		t.Fatalf("native Go Relay typing receipt incomplete: %s", output)
	}
	t.Logf("typing native resources: peak TLS connections=%d, RSS before=%d bytes, RSS after=%d bytes, elapsed=%d ms",
		result.PeakTLSConnections, result.RSSBeforeBytes, result.RSSAfterBytes, result.ElapsedMs)
}
