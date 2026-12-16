//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type synchronizedCapacityLog struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (log *synchronizedCapacityLog) Write(p []byte) (int, error) {
	log.mu.Lock()
	defer log.mu.Unlock()
	return log.data.Write(p)
}

func (log *synchronizedCapacityLog) String() string {
	log.mu.Lock()
	defer log.mu.Unlock()
	return log.data.String()
}

// This runs the actual Python Host journal and neutral socket in a separate
// process against a Go SQLite writer and managed Relay lifecycle. The synthetic
// project/peer fixture is not installed Compose process authentication.
func TestRelayCapacityFirstBootstrapAcrossHostProcess(t *testing.T) {
	if os.Geteuid() == 0 || os.Getegid() == 0 {
		t.Skip("Host coordinator fixture requires a non-root Server peer")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python 3 unavailable for cross-process Host qualification")
	}
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	store := fixture.runtime.store
	for _, setting := range []string{`PRAGMA journal_mode=WAL`, `PRAGMA synchronous=FULL`} {
		if _, err := store.db.ExecContext(t.Context(), setting); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.createRelayCapacityProjectionTable(t.Context()); err != nil {
		t.Fatal(err)
	}
	var sequence int
	var databaseName, databasePath string
	if err := store.db.QueryRowContext(t.Context(), `PRAGMA database_list`).Scan(&sequence, &databaseName, &databasePath); err != nil ||
		databaseName != "main" || databasePath == "" {
		t.Fatalf("Go SQLite file unavailable to Host fixture: %v", err)
	}
	contextRecord := map[string]any{
		"project": "pawtalk-012345abcdef",
		"scope": map[string]any{"relayID": fixture.scope.RelayID,
			"relayGeneration": fixture.scope.GenerationID},
		"f": map[string]any{"revision": fixture.initial.Revision,
			"operation": fixture.initial.Operation, "digest": fixture.initial.Digest},
	}
	contextBytes, err := json.Marshal(contextRecord)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := filepath.Join(t.TempDir(), "capacity.sock")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	process := exec.CommandContext(ctx, python, "-u", filepath.Join("testdata", "relay_capacity_host_bootstrap.py"))
	process.Env = append(os.Environ(),
		"PYTHONPATH="+filepath.Join("..", "manager", "linux")+":"+filepath.Join("..", "manager", "tests")+":"+filepath.Join("..", ".."),
		"CAPACITY_FIXTURE_DATABASE="+databasePath,
		"CAPACITY_FIXTURE_SOCKET="+endpoint,
		"CAPACITY_FIXTURE_CONTEXT="+string(contextBytes))
	stdout, err := process.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := process.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr synchronizedCapacityLog
	process.Stderr = &stderr
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		cancel()
		_ = stdin.Close()
		if !waited {
			_ = process.Wait()
		}
	}()
	reader := bufio.NewReader(stdout)
	readHostLine := func() string {
		t.Helper()
		type reply struct {
			line string
			err  error
		}
		ready := make(chan reply, 1)
		go func() { line, err := reader.ReadString('\n'); ready <- reply{line, err} }()
		select {
		case response := <-ready:
			if response.err != nil {
				t.Fatalf("Python Host stopped: %v; %s", response.err, stderr.String())
			}
			return strings.TrimSpace(response.line)
		case <-ctx.Done():
			t.Fatalf("Python Host timed out: %s", stderr.String())
			return ""
		}
	}
	drain, err := decodeRelayCapacityCommand([]byte(readHostLine()))
	if err != nil {
		t.Fatalf("Python Host DRAIN differs from Go: %v; %s", err, stderr.String())
	}
	var key [32]byte
	for index := range key {
		key[index] = byte(index + 1)
	}
	client, err := newRelayCapacityNeutralClient(endpoint, key, strings.Repeat("7", 64), strings.Repeat("8", 64))
	if err != nil {
		t.Fatal(err)
	}
	if err := client.acknowledgeDrained(ctx, drain); err != nil {
		t.Fatalf("Go DRAINED receipt was refused by Host: %v; %s", err, stderr.String())
	}
	command, err := decodeRelayCapacityCommand([]byte(readHostLine()))
	if err != nil || relayCapacityString(command.record, "desiredState") != "OPEN" {
		t.Fatalf("Host P/M/H did not produce exact OPEN_INTENT: %v; %s", err, stderr.String())
	}
	host, err := newRelayCapacityObservedHost(client, store, fixture.scope)
	if err != nil {
		t.Fatal(err)
	}
	community := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	lifecycle := newManagedRelayLifecycleHTTP(community)
	owners := 0
	driver, err := newRelayCapacityManagedDriver(host, lifecycle, fixture.runtime,
		fixture.scope, "", time.Now,
		func(_ context.Context, requested *relayCapacityCommand, proof *relayCapacityProofContent,
			f relayHostAuthorityHead) error {
			if requested.digest != command.digest || f != fixture.initial ||
				proof != nil && relayCapacityString(proof.record, "currentFHead") != f.Digest {
				return errRelayCapacityLifecycle
			}
			return nil
		},
		func(relayCapacitySnapshot) (standaloneRelayOwner, error) {
			owners++
			return func(_ context.Context, writer *membershipStore, _ string) (*relayMailboxHTTPHandler, func(), error) {
				if writer != store {
					return nil, nil, errRelayCapacityLifecycle
				}
				return newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: fixture.gate}, 1).(*relayMailboxHTTPHandler),
					func() {}, nil
			}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if err := driver.bootstrapInitial(ctx); err != nil {
		t.Fatalf("real Host bootstrap failed: %v; %s", err, stderr.String())
	}
	committed, err := store.readRelayCapacityProjection(ctx)
	if err != nil || committed.revision != 2 || committed.digest != command.digest ||
		lifecycle.active != nil || owners != 0 {
		t.Fatalf("bootstrap opened or failed to commit exact S/C: %+v, %v, owners %d", committed, err, owners)
	}
	if err := driver.bootstrapInitial(ctx); err == nil {
		t.Fatal("same Host bootstrap rewrote first S/C")
	}
	if _, err := fmt.Fprintln(stdin, "PHASE"); err != nil {
		t.Fatal(err)
	}
	if line := readHostLine(); line != "OPEN_INTENT" {
		t.Fatalf("first S/C unexpectedly confirmed Host OPEN: %q; %s", line, stderr.String())
	}
	if err := driver.step(ctx); err != nil {
		t.Fatalf("fresh Host proof did not confirm and open Relay: %v; %s", err, stderr.String())
	}
	if _, err := fmt.Fprintln(stdin, "PHASE"); err != nil {
		t.Fatal(err)
	}
	if line := readHostLine(); line != "OPEN_CONFIRMED" {
		t.Fatalf("Relay opened without durable Host confirmation: %q; %s", line, stderr.String())
	}
	after, err := store.readRelayCapacityProjection(ctx)
	if err != nil || !bytes.Equal(committed.projection, after.projection) ||
		!bytes.Equal(committed.command, after.command) || lifecycle.active == nil || owners != 1 {
		t.Fatalf("confirmed OPEN rewrote S/C or failed to prepare owner: %v, owners %d", err, owners)
	}
	if _, err := fmt.Fprintln(stdin, "STOP"); err != nil {
		t.Fatal(err)
	}
	if err := process.Wait(); err != nil {
		t.Fatalf("Python Host process failed: %v; %s", err, stderr.String())
	}
	waited = true
	if err := driver.run(ctx, 10*time.Millisecond); err == nil {
		t.Fatal("lost Host did not terminate managed Relay loop")
	}
	if lifecycle.active != nil || !lifecycle.managedClosed {
		t.Fatal("Host loss left Relay active")
	}
	communityReply := httptest.NewRecorder()
	lifecycle.ServeHTTP(communityReply, httptest.NewRequest(http.MethodGet, "/health", nil))
	if communityReply.Code != http.StatusNoContent {
		t.Fatal("Host loss interrupted Community route")
	}
}
