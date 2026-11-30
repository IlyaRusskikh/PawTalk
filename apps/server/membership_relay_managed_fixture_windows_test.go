package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"pawtalk/server/internal/relaypolicy"
)

// TestWindowsRelayManagedStartupFixture runs only when the isolated native
// Manager fixture explicitly launches this disposable Server test binary.
func TestWindowsRelayManagedStartupFixture(t *testing.T) {
	if len(os.Args) < 4 || os.Args[2] != "--" {
		return
	}
	args := os.Args[3:]
	switch {
	case len(args) == 4 && args[0] == "plan":
		binding, err := parseRelayStartupBinding(args[1])
		if err != nil {
			t.Fatal(err)
		}
		head, err := planRelayGenesis(t.Context(),
			relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}, args[2])
		if err != nil {
			t.Fatal(err)
		}
		writeWindowsRelayFixtureResult(t, args[3], "fixture-genesis-plan.json", head)
	case len(args) == 5 && args[0] == "verify":
		runWindowsRelayStartupFixture(t, args[1], args[2], args[3], args[4])
	case len(args) == 7 && args[0] == "serve":
		runWindowsRelayStandaloneFixture(t, args[1], args[2], args[3], args[4], args[5], args[6], "", false, false, false)
	case len(args) == 8 && (args[0] == "serve-scoped" || args[0] == "serve-scoped-managed-input" ||
		args[0] == "serve-scoped-terminal-checkpoint" || args[0] == "serve-scoped-embedded-checkpoint"):
		if !filepath.IsAbs(args[7]) {
			t.Fatal("invalid fixture installation root")
		}
		embedded := args[0] == "serve-scoped-embedded-checkpoint"
		runWindowsRelayStandaloneFixture(t, args[1], args[2], args[3], args[4], args[5], args[6], args[7],
			args[0] != "serve-scoped", args[0] == "serve-scoped-terminal-checkpoint" || embedded, embedded)
	default:
		t.Fatal("invalid isolated Windows launch arguments")
	}
}

func runWindowsRelayStartupFixture(t *testing.T, inherited, rawBinding, genesis, directory string) {
	t.Helper()
	if !filepath.IsAbs(directory) || filepath.Base(directory) != "fixture-server" {
		t.Fatal("invalid fixture Server directory")
	}
	handle, err := strconv.ParseUint(inherited, 10, 64)
	if err != nil || uint64(windows.Handle(handle)) != handle {
		t.Fatal("invalid fixture bootstrap handle", err)
	}
	binding, err := parseRelayStartupBinding(rawBinding)
	if err != nil {
		t.Fatal(err)
	}
	store, err := openMembershipStore(filepath.Join(directory, "membership.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	if err := verifyConfiguredStandaloneRelayAuthority(ctx, store, binding, genesis); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatal("ordinary Windows startup accepted Relay qualification")
	}

	// The fixture substitutes only the OS account used as pipe owner. The
	// production entry uses LocalSystem and has no such selection path.
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, err := readWindowsRelayBootstrap(windows.Handle(handle), user.User.Sid)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(bootstrap.manager)
	defer clear(bootstrap.secret[:])
	transport, err := relayWindowsTransportForProcess(bootstrap.pipe, bootstrap.manager, user.User.Sid)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(transport.host)
	var result struct {
		Denied bool                   `json:"denied"`
		Head   relayHostAuthorityHead `json:"head"`
	}
	err = verifyOrInitializeRelayStartup(ctx, store, binding, genesis, bootstrap.secret, time.Now, transport.observe, transport.genesis)
	if errors.Is(err, errRelayHostObservationDenied) {
		result.Denied = true
	} else if err != nil {
		t.Fatal(err)
	}
	result.Head, err = startupRelayAuthority(store, binding).readStartupHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	writeWindowsRelayFixtureResult(t, directory, "fixture-server-proof.json", result)
}

func writeWindowsRelayFixtureResult(t *testing.T, directory, name string, value any) {
	t.Helper()
	if !filepath.IsAbs(directory) || filepath.Base(directory) != "fixture-server" {
		t.Fatal("invalid isolated fixture output directory")
	}
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, name), data, 0600); err != nil {
		t.Fatal(err)
	}
}
