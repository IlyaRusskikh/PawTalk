//go:build windows

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const windowsRelayMigrationTestRole = "PAWTALK_TEST_WINDOWS_RELAY_MIGRATION_WORKER"

func TestWindowsSuccessorPrekeyWorkerCommandsAreDistinct(t *testing.T) {
	if got, ok := windowsRelayMigrationWorkerArgument(windowsRelaySuccessorPrekeyMigration, false); !ok || got != "relay-successor-prekey-plan-worker" {
		t.Fatal("v6 plan worker unavailable")
	}
	if got, ok := windowsRelayMigrationWorkerArgument(windowsRelaySuccessorPrekeyMigration, true); !ok || got != "relay-successor-prekey-commit-worker" {
		t.Fatal("v6 commit worker unavailable")
	}
	for _, kind := range []windowsRelayMigrationKind{windowsRelayPreacceptMigration, windowsRelayDecisionMigration} {
		plan, _ := windowsRelayMigrationWorkerArgument(kind, false)
		if plan == "relay-successor-prekey-plan-worker" {
			t.Fatal("v6 plan command reused")
		}
	}
}

func TestWindowsRelayMigrationWorkerFixture(t *testing.T) {
	role := os.Getenv(windowsRelayMigrationTestRole)
	if role == "" {
		return
	}
	if role == "too-large" {
		_, _ = os.Stdout.Write([]byte(strings.Repeat("x", windowsRelayMigrationFrameLimit+1)))
		os.Exit(0)
	}
	request, err := io.ReadAll(io.LimitReader(os.Stdin, windowsRelayMigrationFrameLimit+1))
	if err != nil || len(request) > windowsRelayMigrationFrameLimit {
		os.Exit(2)
	}
	var frame windowsRelayMigrationFrame
	if json.Unmarshal(request, &frame) != nil {
		os.Exit(3)
	}
	key, err := hex.DecodeString(frame.Key)
	if err != nil || len(key) != 32 {
		os.Exit(4)
	}
	var secret [32]byte
	copy(secret[:], key)
	clear(key)
	frame.Key = ""
	frame.Successor = &windowsRelayAuthorityHead{Revision: frame.Head.Revision + 1,
		Operation: frame.Operation, Digest: strings.Repeat("7", 64)}
	_, domain, _ := windowsRelayMigrationDomains(windowsRelayDecisionMigration, false)
	mac, err := windowsRelayHostFrameMAC(secret, domain, windowsRelayMigrationFields(frame, true))
	clear(secret[:])
	if err != nil {
		os.Exit(5)
	}
	frame.MAC = hex.EncodeToString(mac)
	response, err := json.Marshal(frame)
	if err != nil {
		os.Exit(6)
	}
	response = append(response, '\n')
	if role == "two-lines" {
		response = append(response, response...)
	}
	_, _ = os.Stdout.Write(response)
	os.Exit(0)
}

func TestWindowsRelayMigrationWorkerChildPipeAndBound(t *testing.T) {
	request, _, secret := testWindowsRelayMigrationFrame(t, windowsRelayDecisionMigration, false)
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"valid", "too-large", "two-lines"} {
		t.Run(role, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, path, "-test.run=^TestWindowsRelayMigrationWorkerFixture$")
			command.Env = append(os.Environ(), windowsRelayMigrationTestRole+"="+role)
			response, err := exchangeWindowsRelayMigrationWorker(ctx, request, command)
			if role == "valid" {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := verifyWindowsRelayMigrationWorkerResponse(windowsRelayDecisionMigration,
					false, request, response, secret); err != nil {
					t.Fatal(err)
				}
			} else if err == nil && len(response) <= windowsRelayMigrationFrameLimit && role == "too-large" {
				t.Fatal("oversized worker reply accepted")
			} else if err == nil && role == "two-lines" {
				if _, err := verifyWindowsRelayMigrationWorkerResponse(windowsRelayDecisionMigration,
					false, request, response, secret); err == nil {
					t.Fatal("two worker frames accepted")
				}
			}
		})
	}
}
