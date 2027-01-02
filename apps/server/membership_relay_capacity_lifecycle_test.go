package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayCapacityLifecycleTestHost struct {
	commands []*relayCapacityCommand
	index    int
	proof    map[string]any
	before   func(int)
	acks     int
	denyGet  bool
	getCalls int
	failGet  int
	failPoll int
	pollErr  error
}

func (host *relayCapacityLifecycleTestHost) poll(context.Context) (*relayCapacityCommand, error) {
	if host.before != nil {
		host.before(host.index)
	}
	if host.index >= len(host.commands) {
		return nil, errors.New("Host lost")
	}
	if host.pollErr != nil && host.index == host.failPoll {
		host.index++
		return nil, host.pollErr
	}
	command := host.commands[host.index]
	host.index++
	return command, nil
}

func (host *relayCapacityLifecycleTestHost) getCapacity(_ context.Context, command *relayCapacityCommand,
	localF relayHostAuthorityHead, _ []byte, _ func() time.Time) (*relayCapacityProofContent, error) {
	host.getCalls++
	if host.denyGet || host.getCalls == host.failGet {
		return nil, errRelayCapacityLifecycle
	}
	proof := make(map[string]any, len(host.proof))
	for key, value := range host.proof {
		proof[key] = value
	}
	proof["commandRevision"] = command.record["commandRevision"]
	proof["operationID"] = command.record["operationID"]
	proof["commandDigest"] = command.digest
	proof["currentFRevision"] = "1"
	proof["currentFOperation"] = localF.Operation
	proof["currentFHead"] = localF.Digest
	return &relayCapacityProofContent{record: proof, limits: proof["limits"].(map[string]any)}, nil
}

func (host *relayCapacityLifecycleTestHost) bootstrapCapacity(ctx context.Context, command *relayCapacityCommand,
	localF relayHostAuthorityHead, clock func() time.Time) (*relayCapacityProofContent, error) {
	denied := host.denyGet
	host.denyGet = false
	defer func() { host.denyGet = denied }()
	return host.getCapacity(ctx, command, localF, nil, clock)
}

func TestRelayCapacityFirstBootstrapCommitsClosedAndRejectsRetry(t *testing.T) {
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
	commandRaw, _ := json.Marshal(map[string]any{
		"wireVersion": "1", "commandRevision": "2", "operationID": strings.Repeat("3", 64),
		"desiredState": "OPEN", "hostAuthorityID": strings.Repeat("4", 64),
		"authorityEpoch": strings.Repeat("5", 64), "hostAuthorityHead": fixture.initial.Digest,
		"relayID": fixture.scope.RelayID, "relayGeneration": fixture.scope.GenerationID,
		"capacityRevision": "1", "policyDigest": strings.Repeat("6", 64),
		"runtimeInstanceID": strings.Repeat("7", 64), "sessionNonce": strings.Repeat("8", 64),
	})
	command, err := decodeRelayCapacityCommand(commandRaw)
	if err != nil {
		t.Fatal(err)
	}
	host := &relayCapacityLifecycleTestHost{commands: []*relayCapacityCommand{command, command, command, command, command, command, command},
		proof: map[string]any{
			"hostAuthorityID": command.record["hostAuthorityID"], "authorityEpoch": command.record["authorityEpoch"],
			"relayID": fixture.scope.RelayID, "relayGeneration": fixture.scope.GenerationID,
			"capacityRevision": "1", "policyDigest": command.record["policyDigest"],
			"capacityHeadDigest": strings.Repeat("a", 64),
			"limits": map[string]any{"maxProfiles": "50", "maxConnections": "25",
				"maxAttachmentBytes": "2000000000", "maxQueuedBytes": "128000000", "messageTTLMs": "1209600000"},
		}}
	lifecycle := newManagedRelayLifecycleHTTP(http.NotFoundHandler())
	preparations := 0
	failPreparation := true
	driver := &relayCapacityManagedDriver{host: host, lifecycle: lifecycle, runtime: fixture.runtime,
		store: store, scope: fixture.scope, clock: time.Now,
		readF: func(context.Context) (relayHostAuthorityHead, error) { return fixture.initial, nil },
		qualify: func(context.Context, *relayCapacityCommand, *relayCapacityProofContent, relayHostAuthorityHead) error {
			return nil
		},
		ownerForSnapshot: func(relayCapacitySnapshot) (standaloneRelayOwner, error) {
			preparations++
			return func(_ context.Context, writer *membershipStore, _ string) (*relayMailboxHTTPHandler, func(), error) {
				if failPreparation {
					failPreparation = false
					return nil, nil, errRelayCapacityLifecycle
				}
				if writer != store {
					return nil, nil, errRelayCapacityLifecycle
				}
				return newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: fixture.gate}, 1).(*relayMailboxHTTPHandler),
					func() {}, nil
			}, nil
		},
	}
	if err := driver.bootstrapInitial(t.Context()); err != nil {
		t.Fatalf("first bootstrap: %v", err)
	}
	stored, err := store.readRelayCapacityProjection(t.Context())
	if err != nil || stored.revision != 2 || stored.digest != command.digest {
		t.Fatalf("first S/C not committed exactly: %+v, %v", stored, err)
	}
	if lifecycle.active != nil || !lifecycle.managedClosed {
		t.Fatal("bootstrap opened Relay before Host confirmation")
	}
	if preparations != 0 {
		t.Fatal("bootstrap prepared owner before Host confirmation")
	}
	// An explicit drain before the first OPEN has revision zero. It must still
	// fence the same confirmed S/C; a fresh proof cannot undo the closure.
	preOpenClosed := newManagedRelayLifecycleHTTP(http.NotFoundHandler())
	preOpenDriver := *driver
	preOpenDriver.lifecycle = preOpenClosed
	preOpenDriver.host = &relayCapacityLifecycleTestHost{
		commands: []*relayCapacityCommand{command}, proof: host.proof}
	if err := preOpenClosed.drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := preOpenDriver.step(t.Context()); err == nil || preOpenClosed.active != nil || preparations != 0 {
		t.Fatal("pre-first-open drain was bypassed by the same confirmed command")
	}
	if err := driver.bootstrapInitial(t.Context()); err == nil {
		t.Fatal("repeated bootstrap rewrote committed S/C")
	}
	host.denyGet = true // Host remains at OPEN_INTENT until fresh S/C confirmation.
	if err := driver.step(t.Context()); err == nil || lifecycle.active != nil {
		t.Fatal("ordinary step opened before separate Host confirmation")
	}
	host.denyGet = false // Simulate Host's durable OPEN_CONFIRMED proof gate.
	if err := driver.step(t.Context()); err == nil || lifecycle.active != nil ||
		!lifecycle.managedClosed || lifecycle.managedRevision != command.revision {
		t.Fatal("failed preparation did not retain closed retry state")
	}
	host.failGet = host.getCalls + 2 // Next second, post-preparation GET fails.
	if err := driver.step(t.Context()); err == nil || lifecycle.active != nil || !lifecycle.managedClosed {
		t.Fatal("failed final Host recheck published Relay")
	}
	host.failGet = 0
	if err := driver.step(t.Context()); err != nil {
		t.Fatalf("confirmed same-revision OPEN retry: %v", err)
	}
	after, err := store.readRelayCapacityProjection(t.Context())
	if err != nil || !bytes.Equal(after.projection, stored.projection) ||
		after.revision != stored.revision || after.digest != stored.digest ||
		lifecycle.active == nil || lifecycle.managedClosed || preparations != 3 {
		t.Fatalf("confirmed OPEN changed S/C or stayed closed: %+v, %v, owners %d", after, err, preparations)
	}
	if err := lifecycle.drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := driver.step(t.Context()); err == nil || lifecycle.active != nil {
		t.Fatal("explicit drain reopened the same confirmed revision")
	}
}

func TestQualifiedCapacityDriverRunsFirstDrainBootstrapAndConfirmedOpen(t *testing.T) {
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
	base := map[string]any{
		"wireVersion": "1", "commandRevision": "1", "operationID": strings.Repeat("3", 64),
		"desiredState": "DRAIN", "hostAuthorityID": strings.Repeat("4", 64),
		"authorityEpoch": strings.Repeat("5", 64), "hostAuthorityHead": fixture.initial.Digest,
		"relayID": fixture.scope.RelayID, "relayGeneration": fixture.scope.GenerationID,
		"capacityRevision": "1", "policyDigest": strings.Repeat("6", 64),
		"runtimeInstanceID": strings.Repeat("7", 64), "sessionNonce": strings.Repeat("8", 64),
	}
	decode := func(record map[string]any) *relayCapacityCommand {
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		command, err := decodeRelayCapacityCommand(raw)
		if err != nil {
			t.Fatal(err)
		}
		return command
	}
	drain := decode(base)
	opened := make(map[string]any, len(base))
	for name, value := range base {
		opened[name] = value
	}
	opened["commandRevision"], opened["operationID"], opened["desiredState"] = "2", strings.Repeat("9", 64), "OPEN"
	open := decode(opened)
	host := &relayCapacityLifecycleTestHost{commands: []*relayCapacityCommand{drain, open, open, open},
		proof: map[string]any{
			"hostAuthorityID": opened["hostAuthorityID"], "authorityEpoch": opened["authorityEpoch"],
			"relayID": fixture.scope.RelayID, "relayGeneration": fixture.scope.GenerationID,
			"capacityRevision": "1", "policyDigest": opened["policyDigest"],
			"capacityHeadDigest": strings.Repeat("a", 64),
			"limits": map[string]any{"maxProfiles": "50", "maxConnections": "25",
				"maxAttachmentBytes": "2000000000", "maxQueuedBytes": "128000000", "messageTTLMs": "1209600000"},
		}}
	lifecycle := newManagedRelayLifecycleHTTP(http.NotFoundHandler())
	preparations := 0
	driver := &relayCapacityManagedDriver{host: host, lifecycle: lifecycle, runtime: fixture.runtime,
		store: store, scope: fixture.scope, clock: time.Now, allowFirstBootstrap: true,
		readF: func(context.Context) (relayHostAuthorityHead, error) { return fixture.initial, nil },
		qualify: func(context.Context, *relayCapacityCommand, *relayCapacityProofContent, relayHostAuthorityHead) error {
			return nil
		},
		ownerForSnapshot: func(relayCapacitySnapshot) (standaloneRelayOwner, error) {
			preparations++
			return func(_ context.Context, writer *membershipStore, _ string) (*relayMailboxHTTPHandler, func(), error) {
				if writer != store {
					return nil, nil, errRelayCapacityLifecycle
				}
				return newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: fixture.gate}, 1).(*relayMailboxHTTPHandler),
					func() {}, nil
			}, nil
		}}
	host.before = func(index int) {
		switch index {
		case 1:
			if lifecycle.active != nil || host.acks != 1 {
				t.Error("first DRAIN did not leave Relay closed and acknowledged")
			}
		case 2:
			stored, err := store.readRelayCapacityProjection(t.Context())
			if err != nil || stored.revision != 2 || lifecycle.active != nil || preparations != 0 {
				t.Errorf("first S/C was not committed closed: revision %d, error %v", stored.revision, err)
			}
			host.denyGet = true // Host confirmation is temporarily unavailable.
		case 3:
			host.denyGet = false
		case 4:
			if lifecycle.active == nil || preparations != 1 {
				t.Error("first confirmed OPEN was not installed before Host loss")
			}
		}
	}
	if err := driver.run(t.Context(), time.Millisecond); err == nil || err.Error() != "Host lost" {
		t.Fatalf("first-policy driver did not reach confirmed OPEN and Host loss: %v; poll=%d ACKs=%d owners=%d GETs=%d", err, host.index, host.acks, preparations, host.getCalls)
	}
	if host.acks != 1 || preparations != 1 || lifecycle.active != nil {
		t.Fatalf("first-policy lifecycle leaked after Host loss: ACKs %d, owners %d", host.acks, preparations)
	}
}

func (host *relayCapacityLifecycleTestHost) acknowledgeDrained(_ context.Context, command *relayCapacityCommand) error {
	if relayCapacityString(command.record, "desiredState") != "DRAIN" {
		return errRelayCapacityLifecycle
	}
	host.acks++
	return nil
}

func TestRelayCapacityManagedDriverCommunityContinuityAndHostLoss(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	store := fixture.runtime.store
	if _, err := store.db.ExecContext(t.Context(), `PRAGMA journal_mode=WAL`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(t.Context(), `PRAGMA synchronous=FULL`); err != nil {
		t.Fatal(err)
	}
	if err := store.createRelayCapacityProjectionTable(t.Context()); err != nil {
		t.Fatal(err)
	}
	project := fixture.scope
	policyDigest, capacityHead := strings.Repeat("a", 64), strings.Repeat("b", 64)
	base := map[string]any{
		"wireVersion": "1", "commandRevision": "1", "operationID": strings.Repeat("c", 64),
		"desiredState": "OPEN", "hostAuthorityID": strings.Repeat("d", 64),
		"authorityEpoch": strings.Repeat("e", 64), "hostAuthorityHead": fixture.initial.Digest,
		"relayID": project.RelayID, "relayGeneration": project.GenerationID,
		"capacityRevision": "1", "policyDigest": policyDigest,
		"runtimeInstanceID": strings.Repeat("f", 64), "sessionNonce": strings.Repeat("1", 64),
	}
	projection := map[string]any{"schemaVersion": "1", "hostAuthorityID": base["hostAuthorityID"],
		"authorityEpoch": base["authorityEpoch"], "relayID": project.RelayID,
		"relayGeneration": project.GenerationID, "capacityRevision": "1", "policyDigest": policyDigest,
		"capacityHeadDigest": capacityHead}
	projectionRaw, _ := json.Marshal(projection)
	baseRaw, _ := json.Marshal(base)
	if err := store.commitRelayCapacityProjection(t.Context(), projectionRaw, baseRaw, nil); err != nil {
		t.Fatalf("seed independently authorized S genesis: %v", err)
	}
	makeCommand := func(revision, operation, action string) *relayCapacityCommand {
		copy := make(map[string]any, len(base))
		for key, value := range base {
			copy[key] = value
		}
		copy["commandRevision"], copy["operationID"], copy["desiredState"] = revision, strings.Repeat(operation, 64), action
		raw, _ := json.Marshal(copy)
		command, err := decodeRelayCapacityCommand(raw)
		if err != nil {
			t.Fatal(err)
		}
		return command
	}
	community := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	lifecycle := newManagedRelayLifecycleHTTP(community)
	request := func(path string) int {
		response := httptest.NewRecorder()
		lifecycle.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		return response.Code
	}
	host := &relayCapacityLifecycleTestHost{commands: []*relayCapacityCommand{
		makeCommand("2", "2", "OPEN"), makeCommand("2", "2", "OPEN"),
		// A signed IDLE after Host F changes closes the old Relay but keeps
		// the worker able to receive a separately authorized DRAIN/OPEN.
		nil,
		makeCommand("3", "3", "DRAIN"), makeCommand("3", "3", "DRAIN"), makeCommand("4", "4", "OPEN"),
		makeCommand("4", "4", "OPEN"),
	}, proof: map[string]any{
		"hostAuthorityID": base["hostAuthorityID"], "authorityEpoch": base["authorityEpoch"],
		"relayID": project.RelayID, "relayGeneration": project.GenerationID,
		"capacityRevision": "1", "policyDigest": policyDigest, "capacityHeadDigest": capacityHead,
		"limits": map[string]any{"maxProfiles": "50", "maxConnections": "25",
			"maxAttachmentBytes": "2000000000", "maxQueuedBytes": "128000000", "messageTTLMs": "1209600000"},
	}}
	host.before = func(index int) {
		if request("/healthz") != http.StatusNoContent {
			t.Error("Community stopped during Relay lifecycle")
		}
		if index == 1 || index == 2 || index == 6 || index == 7 {
			lifecycle.mu.Lock()
			opened := lifecycle.active != nil && !lifecycle.managedClosed
			lifecycle.mu.Unlock()
			if !opened {
				t.Error("exact repeated OPEN did not retain the qualified Relay")
			}
		}
		if (index == 3 || index == 4 || index == 5) &&
			(request(relayMailboxHTTPPath) != http.StatusServiceUnavailable || host.acks != index-3) {
			t.Error("IDLE and DRAIN did not keep Relay closed before Host acknowledgment")
		}
	}
	preparations := 0
	driver := &relayCapacityManagedDriver{
		host: host, lifecycle: lifecycle, runtime: fixture.runtime, store: store, scope: project,
		clock: time.Now,
		readF: func(context.Context) (relayHostAuthorityHead, error) { return fixture.initial, nil },
		qualify: func(_ context.Context, _ *relayCapacityCommand, _ *relayCapacityProofContent,
			_ relayHostAuthorityHead) error {
			return nil
		},
		ownerForSnapshot: func(snapshot relayCapacitySnapshot) (standaloneRelayOwner, error) {
			preparations++
			if snapshot.relayID != project.RelayID || snapshot.generation != project.GenerationID {
				return nil, errRelayCapacityLifecycle
			}
			return func(_ context.Context, writer *membershipStore, _ string) (*relayMailboxHTTPHandler, func(), error) {
				if writer != store {
					return nil, nil, errRelayCapacityLifecycle
				}
				handler := newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: fixture.gate}, 1).(*relayMailboxHTTPHandler)
				return handler, func() {}, nil
			}, nil
		},
	}
	if err := driver.run(t.Context(), time.Millisecond); err == nil || err.Error() != "Host lost" {
		t.Fatalf("Host loss did not terminate managed driver: %v", err)
	}
	if request("/healthz") != http.StatusNoContent || request(relayMailboxHTTPPath) != http.StatusServiceUnavailable {
		t.Fatal("Host loss did not preserve Community and close Relay")
	}
	stored, err := store.readRelayCapacityProjection(t.Context())
	if err != nil || stored.revision != 4 || host.acks != 2 || preparations != 2 {
		t.Fatalf("S/C and DRAIN order: revision=%d acks=%d preparations=%d error=%v",
			stored.revision, host.acks, preparations, err)
	}
	changedF := fixture.initial
	changedF.Digest = strings.Repeat("9", 64)
	next := makeCommand("5", "5", "OPEN")
	nextRaw, _ := json.Marshal(next.record)
	if err := store.commitRelayCapacityProjectionWithFullF(t.Context(), stored.projection, nextRaw,
		stored.projection, project, changedF); err == nil {
		t.Fatal("S/C commit accepted a changed full F")
	}
	unchanged, err := store.readRelayCapacityProjection(t.Context())
	if err != nil || unchanged.revision != 4 {
		t.Fatalf("failed full F check changed durable C: %d, %v", unchanged.revision, err)
	}
}

func TestRelayCapacityManagedDriverWaitsClosedForLiveAuthoritySuccessor(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	store := fixture.runtime.store
	if err := store.createRelayCapacityProjectionTable(t.Context()); err != nil {
		t.Fatal(err)
	}
	commandRaw, _ := json.Marshal(map[string]any{
		"wireVersion": "1", "commandRevision": "2", "operationID": strings.Repeat("3", 64),
		"desiredState": "OPEN", "hostAuthorityID": strings.Repeat("4", 64),
		"authorityEpoch": strings.Repeat("5", 64), "hostAuthorityHead": fixture.initial.Digest,
		"relayID": fixture.scope.RelayID, "relayGeneration": fixture.scope.GenerationID,
		"capacityRevision": "1", "policyDigest": strings.Repeat("6", 64),
		"runtimeInstanceID": strings.Repeat("7", 64), "sessionNonce": strings.Repeat("8", 64),
	})
	command, err := decodeRelayCapacityCommand(commandRaw)
	if err != nil {
		t.Fatal(err)
	}
	projectionRaw, _ := json.Marshal(map[string]any{
		"schemaVersion": "1", "hostAuthorityID": command.record["hostAuthorityID"],
		"authorityEpoch": command.record["authorityEpoch"], "relayID": fixture.scope.RelayID,
		"relayGeneration": fixture.scope.GenerationID, "capacityRevision": "1",
		"policyDigest": command.record["policyDigest"], "capacityHeadDigest": strings.Repeat("a", 64),
	})
	if err := store.commitRelayCapacityProjection(t.Context(), projectionRaw, commandRaw, nil); err != nil {
		t.Fatal(err)
	}
	host := &relayCapacityLifecycleTestHost{commands: []*relayCapacityCommand{command, command, command, command, command, command},
		failPoll: 3, pollErr: errRelayCapacityHostRefreshPending,
		proof: map[string]any{
			"hostAuthorityID": command.record["hostAuthorityID"],
			"authorityEpoch":  command.record["authorityEpoch"], "relayID": fixture.scope.RelayID,
			"relayGeneration": fixture.scope.GenerationID, "capacityRevision": "1",
			"policyDigest": command.record["policyDigest"], "capacityHeadDigest": strings.Repeat("a", 64),
			"limits": map[string]any{"maxProfiles": "50", "maxConnections": "25",
				"maxAttachmentBytes": "2000000000", "maxQueuedBytes": "128000000", "messageTTLMs": "1209600000"},
		}}
	lifecycle := newManagedRelayLifecycleHTTP(http.NotFoundHandler())
	currentF := fixture.initial
	driver := &relayCapacityManagedDriver{host: host, lifecycle: lifecycle, runtime: fixture.runtime,
		store: store, scope: fixture.scope, clock: time.Now, allowFirstBootstrap: true,
		allowLiveAuthorityRefresh: true,
		readF:                     func(context.Context) (relayHostAuthorityHead, error) { return currentF, nil },
		qualify: func(context.Context, *relayCapacityCommand, *relayCapacityProofContent, relayHostAuthorityHead) error {
			return nil
		},
		ownerForSnapshot: func(relayCapacitySnapshot) (standaloneRelayOwner, error) {
			return func(_ context.Context, writer *membershipStore, _ string) (*relayMailboxHTTPHandler, func(), error) {
				return newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: fixture.gate}, 1).(*relayMailboxHTTPHandler),
					func() {}, nil
			}, nil
		},
	}
	if err := driver.step(t.Context()); err != nil || lifecycle.active == nil {
		t.Fatalf("initial confirmed OPEN failed: %v", err)
	}
	if driver.waitForLiveAuthoritySuccessor(t.Context(), errRelayDenyPolicyWire) {
		t.Fatal("unverified deny policy mismatch must not be retried as a transport loss")
	}
	if !driver.waitForLiveAuthoritySuccessor(t.Context(), errors.Join(errRelayDenyPolicyWire, errRelayDenyPolicyTransport)) ||
		lifecycle.active != nil || lifecycle.managedAction != "REFRESH" {
		t.Fatal("temporary deny policy transport loss did not close the Relay for fresh Host proof")
	}
	if !driver.waitForLiveAuthoritySuccessor(t.Context(), errRelayCapacityHostRefreshPending) ||
		lifecycle.active != nil || lifecycle.managedAction != "REFRESH" {
		t.Fatal("transient Host refresh did not close the Relay with a retryable exact command")
	}
	originalOwner := driver.ownerForSnapshot
	driver.ownerForSnapshot = func(snapshot relayCapacitySnapshot) (standaloneRelayOwner, error) {
		driver.ownerForSnapshot = originalOwner
		return nil, errRelayCapacityHostRefreshPending
	}
	if err := driver.step(t.Context()); !errors.Is(err, errRelayCapacityHostRefreshPending) || lifecycle.active != nil ||
		!driver.waitForLiveAuthoritySuccessor(t.Context(), err) {
		t.Fatalf("pending activity replay did not keep the closed Host refresh retryable: %v", err)
	}
	if err := driver.step(t.Context()); err != nil || lifecycle.active == nil || lifecycle.managedClosed {
		t.Fatalf("exact confirmed OPEN did not recover after Host refresh: %v", err)
	}
	// A neutral poll can fail between a guarded F commit and Manager's
	// successor DRAIN. Only an already fenced exact old owner may wait for
	// that command; a live owner or an unchanged F must fail terminally.
	for _, tc := range []struct {
		name, cause              string
		latched, changedF, owner bool
		readErr                  error
		want                     bool
	}{
		{"fenced changed F", "neutral", true, true, true, nil, true},
		{"live old owner", "neutral", false, true, true, nil, false},
		{"unchanged F", "neutral", true, false, true, nil, false},
		{"missing old owner", "neutral", true, true, false, nil, false},
		{"unreadable F", "neutral", true, true, true, errRelayCapacityLifecycle, false},
		{"bad proof", "bad-proof", true, true, true, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := newManagedRelayLifecycleHTTP(http.NotFoundHandler())
			candidate.managedClosed = tc.latched
			candidate.managedAction = "OPEN"
			candidate.managedRevision = command.revision
			if tc.owner {
				candidate.active = &relayLifecycleInstance{handler: http.NotFoundHandler(), release: func() {},
					drained: make(chan struct{}), released: make(chan struct{})}
			}
			observedF := fixture.initial
			if tc.changedF {
				observedF.Digest = strings.Repeat("9", 64)
			}
			candidateDriver := &relayCapacityManagedDriver{lifecycle: candidate, store: store,
				allowLiveAuthorityRefresh: true,
				readF:                     func(context.Context) (relayHostAuthorityHead, error) { return observedF, tc.readErr }}
			cause := errRelayCapacityNeutral
			if tc.cause == "bad-proof" {
				cause = errRelayDenyPolicyWire
			}
			if got := candidateDriver.waitForLiveAuthoritySuccessor(t.Context(), cause); got != tc.want {
				t.Fatalf("neutral successor wait = %v, want %v", got, tc.want)
			}
			if tc.want && (candidate.active != nil || !candidate.managedClosed || candidate.managedAction != "REFRESH") {
				t.Fatal("fenced old owner was not drained before awaiting fresh Host proof")
			}
		})
	}
	// The first stale-OPEN poll can close the exact owner before Manager
	// publishes DRAIN. A second neutral poll must not retire that already
	// closed session, but cannot keep an unrelated or unchanged owner alive.
	for _, tc := range []struct {
		name             string
		changedF, exact bool
		changedStoredC   bool
		want             bool
	}{
		{"paused exact old owner", true, true, false, true},
		{"paused unchanged F", false, true, false, false},
		{"paused wrong command digest", true, false, false, false},
		{"paused changed durable C", true, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.changedStoredC {
				if _, err := store.db.ExecContext(t.Context(),
					`UPDATE relay_capacity_projection SET command_digest=? WHERE id=1`, strings.Repeat("e", 64)); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := store.db.ExecContext(t.Context(),
						`UPDATE relay_capacity_projection SET command_digest=? WHERE id=1`, command.digest); err != nil {
						t.Fatal(err)
					}
				}()
			}
			candidate := newManagedRelayLifecycleHTTP(http.NotFoundHandler())
			candidate.managedClosed = true
			candidate.managedAction = "REFRESH"
			candidate.managedRevision = command.revision
			candidate.managedOperation = relayCapacityString(command.record, "operationID")
			candidate.managedCommandDigest = command.digest
			if !tc.exact {
				candidate.managedCommandDigest = strings.Repeat("f", 64)
			}
			observedF := fixture.initial
			if tc.changedF {
				observedF.Digest = strings.Repeat("9", 64)
			}
			candidateDriver := &relayCapacityManagedDriver{lifecycle: candidate, store: store,
				allowLiveAuthorityRefresh: true,
				readF: func(context.Context) (relayHostAuthorityHead, error) { return observedF, nil }}
			if got := candidateDriver.waitForLiveAuthoritySuccessor(t.Context(), errRelayCapacityNeutral); got != tc.want {
				t.Fatalf("paused neutral successor wait = %v, want %v", got, tc.want)
			}
			if candidate.active != nil || !candidate.managedClosed || candidate.managedAction != "REFRESH" {
				t.Fatal("paused neutral poll changed the closed owner")
			}
		})
	}
	host.before = func(index int) {
		if index == 4 {
			if lifecycle.active != nil || !lifecycle.managedClosed {
				t.Error("Host policy refresh did not close the old Relay")
			}
			currentF.Digest = strings.Repeat("9", 64)
		}
		if index == 5 && (lifecycle.active != nil || !lifecycle.managedClosed) {
			t.Error("old Relay remained open after F advance")
		}
	}
	if err := driver.run(t.Context(), time.Millisecond); err == nil || err.Error() != "Host lost" || host.index != 6 {
		t.Fatalf("driver abandoned pinned session before successor C: error %v, polls %d", err, host.index)
	}
}

func TestRelayCapacityManagedDriverIdleClosesRelayOnly(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	community := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	lifecycle := newManagedRelayLifecycleHTTP(community)
	lifecycle.mu.Lock()
	lifecycle.active = &relayLifecycleInstance{handler: http.NotFoundHandler(), release: func() {},
		drained: make(chan struct{}), released: make(chan struct{})}
	lifecycle.managedClosed = false
	lifecycle.managedRevision = 2
	lifecycle.managedAction = "OPEN"
	lifecycle.mu.Unlock()
	host := &relayCapacityLifecycleTestHost{commands: []*relayCapacityCommand{nil}}
	driver := &relayCapacityManagedDriver{host: host, lifecycle: lifecycle, runtime: fixture.runtime,
		store: fixture.runtime.store, scope: fixture.scope, clock: time.Now,
		readF: func(context.Context) (relayHostAuthorityHead, error) { return fixture.initial, nil },
		qualify: func(context.Context, *relayCapacityCommand, *relayCapacityProofContent, relayHostAuthorityHead) error {
			return nil
		},
		ownerForSnapshot: func(relayCapacitySnapshot) (standaloneRelayOwner, error) { return nil, nil },
	}
	if err := driver.step(t.Context()); err != nil {
		t.Fatalf("Host IDLE failed to close Relay: %v", err)
	}
	if lifecycle.managedAction != "CLOSED" {
		t.Fatalf("Host IDLE became retryable: %s", lifecycle.managedAction)
	}
	for path, expected := range map[string]int{"/healthz": http.StatusNoContent,
		relayMailboxHTTPPath: http.StatusServiceUnavailable} {
		response := httptest.NewRecorder()
		lifecycle.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != expected {
			t.Fatalf("%s after IDLE = %d, want %d", path, response.Code, expected)
		}
	}
}

func TestRetainedManagedActivityKeepsClosedCapacityDriverRetryable(t *testing.T) {
	lifecycle := newManagedRelayLifecycleHTTP(http.NotFoundHandler())
	lifecycle.managedAction = "CLOSED"
	driver := &relayCapacityManagedDriver{lifecycle: lifecycle, allowLiveAuthorityRefresh: true}
	if driver.waitForLiveAuthoritySuccessor(t.Context(), errRelayCapacityHostRefreshPending) ||
		lifecycle.managedAction != "CLOSED" {
		t.Fatal("an unrelated Host policy error reopened an explicitly closed Relay")
	}
	retained := errors.Join(errRelayCapacityHostRefreshPending, errRelayManagedInactivityRecoveryPending)
	if !driver.waitForLiveAuthoritySuccessor(t.Context(), retained) ||
		lifecycle.managedAction != "REFRESH" || !lifecycle.managedClosed {
		t.Fatal("retained accepted activity made the closed capacity driver terminal")
	}
}

func TestRelayCapacityLaterConfirmedOpenAfterHostProofDelay(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	store := fixture.runtime.store
	if err := store.createRelayCapacityProjectionTable(t.Context()); err != nil {
		t.Fatal(err)
	}
	var prior []byte
	var latest *relayCapacityCommand
	for revision := 1; revision <= 3; revision++ {
		policyRevision := strconv.Itoa(revision)
		commandRevision := strconv.Itoa(revision * 2)
		commandRaw, _ := json.Marshal(map[string]any{
			"wireVersion": "1", "commandRevision": commandRevision,
			"operationID":  strings.Repeat(strconv.FormatInt(int64(revision), 16), 64),
			"desiredState": "OPEN", "hostAuthorityID": strings.Repeat("4", 64),
			"authorityEpoch": strings.Repeat("5", 64), "hostAuthorityHead": fixture.initial.Digest,
			"relayID": fixture.scope.RelayID, "relayGeneration": fixture.scope.GenerationID,
			"capacityRevision": policyRevision, "policyDigest": strings.Repeat(strconv.FormatInt(int64(revision+6), 16), 64),
			"runtimeInstanceID": strings.Repeat("7", 64), "sessionNonce": strings.Repeat("8", 64),
		})
		command, err := decodeRelayCapacityCommand(commandRaw)
		if err != nil {
			t.Fatal(err)
		}
		projectionRaw, _ := json.Marshal(map[string]any{
			"schemaVersion": "1", "hostAuthorityID": command.record["hostAuthorityID"],
			"authorityEpoch": command.record["authorityEpoch"], "relayID": fixture.scope.RelayID,
			"relayGeneration": fixture.scope.GenerationID, "capacityRevision": policyRevision,
			"policyDigest": command.record["policyDigest"], "capacityHeadDigest": strings.Repeat(strconv.FormatInt(int64(revision+9), 16), 64),
		})
		if err := store.commitRelayCapacityProjection(t.Context(), projectionRaw, commandRaw, prior); err != nil {
			t.Fatalf("seed policy %s: %v", policyRevision, err)
		}
		prior, latest = projectionRaw, command
	}
	lifecycle := newManagedRelayLifecycleHTTP(http.NotFoundHandler())
	if err := lifecycle.drainManaged(t.Context(), 5, strings.Repeat("d", 64), strings.Repeat("e", 64)); err != nil {
		t.Fatal(err)
	}
	host := &relayCapacityLifecycleTestHost{commands: []*relayCapacityCommand{latest, latest}, denyGet: true,
		proof: map[string]any{
			"hostAuthorityID": latest.record["hostAuthorityID"], "authorityEpoch": latest.record["authorityEpoch"],
			"relayID": fixture.scope.RelayID, "relayGeneration": fixture.scope.GenerationID,
			"capacityRevision": "3", "policyDigest": latest.record["policyDigest"],
			"capacityHeadDigest": strings.Repeat("c", 64),
			"limits": map[string]any{"maxProfiles": "50", "maxConnections": "25",
				"maxAttachmentBytes": "2000000000", "maxQueuedBytes": "128000000", "messageTTLMs": "1209600000"},
		}}
	driver := &relayCapacityManagedDriver{host: host, lifecycle: lifecycle, runtime: fixture.runtime,
		store: store, scope: fixture.scope, clock: time.Now, allowSuccessorConfirmation: true,
		readF: func(context.Context) (relayHostAuthorityHead, error) { return fixture.initial, nil },
		qualify: func(context.Context, *relayCapacityCommand, *relayCapacityProofContent, relayHostAuthorityHead) error {
			return nil
		},
		ownerForSnapshot: func(relayCapacitySnapshot) (standaloneRelayOwner, error) {
			return func(_ context.Context, writer *membershipStore, _ string) (*relayMailboxHTTPHandler, func(), error) {
				if writer != store {
					return nil, nil, errRelayCapacityLifecycle
				}
				return newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: fixture.gate}, 1).(*relayMailboxHTTPHandler), func() {}, nil
			}, nil
		},
	}
	if err := driver.step(t.Context()); !errors.Is(err, errRelayCapacityFirstConfirmationPending) || lifecycle.active != nil {
		t.Fatalf("C6 opened before Host confirmation: %v", err)
	}
	host.denyGet = false
	if err := driver.step(t.Context()); err != nil || lifecycle.active == nil || lifecycle.managedClosed {
		t.Fatalf("C6 did not open after exact Host confirmation: %v", err)
	}
	// The Server can publish S/C before Manager durably records the same
	// OPEN_CONFIRMED. Close the active route on a failed retain proof, then
	// reopen only after a new exact Host proof becomes available.
	host.commands = append(host.commands, latest, latest)
	host.denyGet = true
	if err := driver.step(t.Context()); !errors.Is(err, errRelayCapacityFirstConfirmationPending) ||
		lifecycle.active != nil || !lifecycle.managedClosed || lifecycle.managedAction != "REFRESH" {
		t.Fatalf("active C6 stayed open without Host confirmation: %v", err)
	}
	host.denyGet = false
	if err := driver.step(t.Context()); err != nil || lifecycle.active == nil || lifecycle.managedClosed {
		t.Fatalf("C6 did not reopen after fresh exact Host proof: %v", err)
	}
	for _, tc := range []struct {
		name             string
		wrongRevision    bool
		wrongDigest      bool
		nonSuccessor     bool
		staleF           bool
	}{
		{name: "wrong active revision", wrongRevision: true},
		{name: "wrong active digest", wrongDigest: true},
		{name: "non successor", nonSuccessor: true},
		{name: "stale F", staleF: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := newManagedRelayLifecycleHTTP(http.NotFoundHandler())
			candidate.active = &relayLifecycleInstance{handler: http.NotFoundHandler(), release: func() {},
				drained: make(chan struct{}), released: make(chan struct{})}
			candidate.managedClosed = false
			candidate.managedRevision = latest.revision
			candidate.managedOperation = relayCapacityString(latest.record, "operationID")
			candidate.managedCommandDigest = latest.digest
			candidate.managedAction = "OPEN"
			if tc.wrongRevision {
				candidate.managedRevision--
			}
			if tc.wrongDigest {
				candidate.managedCommandDigest = strings.Repeat("f", 64)
			}
			currentF := fixture.initial
			if tc.staleF {
				currentF.Digest = strings.Repeat("9", 64)
			}
			candidateHost := &relayCapacityLifecycleTestHost{denyGet: true}
			candidateDriver := &relayCapacityManagedDriver{host: candidateHost, lifecycle: candidate,
				store: store, clock: time.Now, allowSuccessorConfirmation: !tc.nonSuccessor,
				readF: func(context.Context) (relayHostAuthorityHead, error) { return currentF, nil }}
			stored, err := store.readRelayCapacityProjection(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if err := candidateDriver.retainOpen(t.Context(), latest, fixture.initial, stored); err == nil ||
				errors.Is(err, errRelayCapacityFirstConfirmationPending) || candidate.active == nil || candidate.managedClosed {
				t.Fatalf("unqualified retain became pending or closed exact owner: %v", err)
			}
		})
	}
}

func TestRelayCapacityManagedDriverRejectsMissingRestoredProjection(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	store := fixture.runtime.store
	if _, err := store.db.ExecContext(t.Context(), `PRAGMA journal_mode=WAL`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(t.Context(), `PRAGMA synchronous=FULL`); err != nil {
		t.Fatal(err)
	}
	if err := store.createRelayCapacityProjectionTable(t.Context()); err != nil {
		t.Fatal(err)
	}
	commandRaw, _ := json.Marshal(map[string]any{
		"wireVersion": "1", "commandRevision": "2", "operationID": strings.Repeat("3", 64),
		"desiredState": "OPEN", "hostAuthorityID": strings.Repeat("4", 64),
		"authorityEpoch": strings.Repeat("5", 64), "hostAuthorityHead": fixture.initial.Digest,
		"relayID": fixture.scope.RelayID, "relayGeneration": fixture.scope.GenerationID,
		"capacityRevision": "1", "policyDigest": strings.Repeat("6", 64),
		"runtimeInstanceID": strings.Repeat("7", 64), "sessionNonce": strings.Repeat("8", 64),
	})
	command, err := decodeRelayCapacityCommand(commandRaw)
	if err != nil {
		t.Fatal(err)
	}
	seedCommand := make(map[string]any, len(command.record))
	for key, value := range command.record {
		seedCommand[key] = value
	}
	seedCommand["commandRevision"], seedCommand["operationID"] = "1", strings.Repeat("9", 64)
	seedRaw, _ := json.Marshal(seedCommand)
	seedProjection, _ := json.Marshal(map[string]any{
		"schemaVersion": "1", "hostAuthorityID": command.record["hostAuthorityID"],
		"authorityEpoch": command.record["authorityEpoch"], "relayID": fixture.scope.RelayID,
		"relayGeneration": fixture.scope.GenerationID, "capacityRevision": "1",
		"policyDigest": command.record["policyDigest"], "capacityHeadDigest": strings.Repeat("a", 64),
	})
	if err := store.commitRelayCapacityProjection(t.Context(), seedProjection, seedRaw, nil); err != nil {
		t.Fatalf("seed prior S before restore: %v", err)
	}
	// Simulate restoring only the Server SQLite payload after a prior S was
	// committed. A valid newer Host command is not evidence that S is virgin.
	if _, err := store.db.ExecContext(t.Context(), `DELETE FROM relay_capacity_projection`); err != nil {
		t.Fatal(err)
	}
	preparations := 0
	driver := &relayCapacityManagedDriver{
		host:      &relayCapacityLifecycleTestHost{commands: []*relayCapacityCommand{command}},
		lifecycle: newManagedRelayLifecycleHTTP(http.NotFoundHandler()), runtime: fixture.runtime,
		store: store, scope: fixture.scope, clock: time.Now,
		readF: func(context.Context) (relayHostAuthorityHead, error) { return fixture.initial, nil },
		qualify: func(context.Context, *relayCapacityCommand, *relayCapacityProofContent, relayHostAuthorityHead) error {
			return nil
		},
		ownerForSnapshot: func(relayCapacitySnapshot) (standaloneRelayOwner, error) {
			preparations++
			return nil, nil
		},
	}
	if err := driver.step(t.Context()); err == nil || preparations != 0 {
		t.Fatalf("missing restored S accepted: %v, owner preparations %d", err, preparations)
	}
}

func TestQualifiedCapacityDriverConstructorRequiresExactOwnerInputs(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	binding := relayHostBinding{Project: "pawtalk-aaaaaaaaaaaa", RelayID: fixture.scope.RelayID,
		Generation: fixture.scope.GenerationID, RuntimeID: strings.Repeat("3", 32)}
	policy := standaloneRelayPolicy{embeddedBroker: true, sessions: relaySessionLimits{MaxActive: 2, MaxPending: 2},
		maxTTL: time.Hour, queue: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128,
			DeviceBrokerBudget: &relaypolicy.DeviceMailboxBrokerBudget{MaxRecords: 2, MaxBytes: 4096,
				PayloadOverheadBytes: relayBrokerMinPayloadCharge, MarkerBytes: relayBrokerMinMarkerCharge}},
		openEmbeddedPayload: func(relaypolicy.FriendCodeScope) (standaloneRelayEmbeddedPayload, error) {
			return standaloneRelayEmbeddedPayload{}, errRelayCapacityLifecycle
		}}
	qualify := func(context.Context, *relayCapacityCommand, *relayCapacityProofContent, relayHostAuthorityHead) error {
		return nil
	}
	args := func(scope relaypolicy.FriendCodeScope, transport standaloneRelayHostTransport) error {
		_, err := newQualifiedRelayCapacityManagedDriver(&relayCapacityLifecycleTestHost{},
			newManagedRelayLifecycleHTTP(http.NotFoundHandler()), fixture.runtime, scope, t.TempDir(), time.Now,
			qualify, binding, "", [32]byte{1}, transport, policy)
		return err
	}
	if err := args(relaypolicy.FriendCodeScope{RelayID: strings.Repeat("f", 64), GenerationID: binding.Generation}, relayDenyPolicyTestHost{}); err == nil {
		t.Fatal("foreign capacity scope accepted")
	}
	if err := args(fixture.scope, nil); err == nil {
		t.Fatal("missing Host observation transport accepted")
	}
	if err := args(fixture.scope, relayDenyPolicyTestHost{}); err != nil {
		t.Fatalf("exact opt-in constructor rejected: %v", err)
	}
	driver, err := newQualifiedRelayCapacityManagedDriver(&relayCapacityLifecycleTestHost{},
		newManagedRelayLifecycleHTTP(http.NotFoundHandler()), fixture.runtime, fixture.scope, t.TempDir(), time.Now,
		qualify, binding, "", [32]byte{1}, relayDenyPolicyTestHost{}, policy)
	if err != nil || !driver.allowFirstBootstrap || !driver.allowSuccessorConfirmation ||
		!driver.allowLiveAuthorityRefresh {
		t.Fatalf("qualified owner cannot retain a closed live-F successor: %+v, %v", driver, err)
	}
}
