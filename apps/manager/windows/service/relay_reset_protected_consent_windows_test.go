//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsProtectedResetGenesisHeadUsesPinnedInstalledImage(t *testing.T) {
	server := os.Getenv("PAWTALK_TEST_RELAY_GENESIS_SERVER_EXE")
	if !filepath.IsAbs(server) {
		t.Skip("requires an exact Windows Server release candidate")
	}
	root := windowsRelayQualifiedTestDirectory(t)
	request, err := newWindowsRelayInstalledPlanRequest(root)
	if err != nil {
		t.Fatal(err)
	}
	fields := fixtureWindowsRelayInstalledPlanFields(request)
	fields["genesis"] = ""
	binary, err := os.ReadFile(server)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "opt", "pawtalk-server", fields["version"], "pawtalk-server.exe")
	fixtureWindowsRelayPlanWrite(t, path, binary)
	digest := sha256.Sum256(binary)
	fields["serverSHA256"] = hex.EncodeToString(digest[:])
	offer := windowsRelayResetOffer{windowsRelayResetProposal: windowsRelayResetProposal{Mode: "new"},
		Plan: fixtureWindowsRelayPlanJSON(t, fields)}
	operation, generation := strings.Repeat("1", 64), strings.Repeat("2", 64)
	head, err := deriveWindowsRelayProtectedResetHead(t.Context(), root, request, offer, generation, operation)
	if err != nil || head.Revision != 1 || head.Operation != operation || !windowsRelayLaunchHex(head.Digest, 64) {
		t.Fatalf("verified Server genesis head: %+v %v", head, err)
	}
	fields["serverSHA256"] = strings.Repeat("0", 64)
	offer.Plan = fixtureWindowsRelayPlanJSON(t, fields)
	if _, err := deriveWindowsRelayProtectedResetHead(context.Background(), root, request, offer, generation, operation); err == nil {
		t.Fatal("changed installed Server image digest accepted")
	}
}
