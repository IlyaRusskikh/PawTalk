package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayResetWorkerTestStream struct {
	input   bytes.Buffer
	pending bytes.Buffer
	frames  []string
	respond func(relayResetWorkerFrame) (any, error)
}

func (stream *relayResetWorkerTestStream) Write(data []byte) (int, error) {
	_, _ = stream.pending.Write(data)
	for bytes.IndexByte(stream.pending.Bytes(), '\n') >= 0 {
		line, _ := stream.pending.ReadBytes('\n')
		var frame relayResetWorkerFrame
		if err := json.Unmarshal(line, &frame); err != nil {
			return len(data), err
		}
		stream.frames = append(stream.frames, frame.Operation)
		reply, err := stream.respond(frame)
		if err != nil {
			return len(data), err
		}
		if reply != nil {
			if err := json.NewEncoder(&stream.input).Encode(reply); err != nil {
				return len(data), err
			}
		}
	}
	return len(data), nil
}

func relayResetWorkerReceiptTestMAC(t *testing.T, domain string, secret [32]byte, input relayResetWorkerInput) string {
	t.Helper()
	binding := input.Binding
	fields := []string{domain, binding.Project, binding.RelayID, binding.Generation, binding.RuntimeID,
		input.Nonce, input.PreviousRelayID, input.PreviousGeneration, strconv.FormatInt(input.Head.Revision, 10),
		input.Head.Operation, input.Head.Digest}
	if input.RestoreOperation != "" {
		fields = append(fields, input.RestoreOperation)
	}
	frame, err := signatureFrame(fields...)
	if err != nil {
		t.Fatal(err)
	}
	digest := hmac.New(sha256.New, secret[:])
	digest.Write(frame)
	return hex.EncodeToString(digest.Sum(nil))
}

func newRelayResetWorkerTestFixture(t *testing.T) (string, *resetHandshakeTestHost, relayResetWorkerInput) {
	t.Helper()
	root := t.TempDir()
	store, err := openMembershipStore(filepath.Join(root, membershipDatabaseFile))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.db.Close() })
	key := newTestMemberSigner(10).device
	session := &relaySessionTestFixture{store: store, now: time.Now().Truncate(time.Millisecond), key: key,
		scope: relaypolicy.FriendCodeScope{RelayID: strings.Repeat("1", 64), GenerationID: strings.Repeat("2", 64)},
		claim: relaySessionClaim{ProfileID: strings.Repeat("a", 64),
			DeviceID: publicKeyID(key.Public().(ed25519.PublicKey)), RosterHead: strings.Repeat("d", 64)}}
	tx := session.tx(t)
	defer tx.Rollback()
	if err := relaypolicy.EnsureSchema(t.Context(), tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	fixture := newRelayResetTestFixture(t, session)
	old := fixture.seedOldAuthority(t, strings.Repeat("c", 64))
	host := &resetHandshakeTestHost{t: t, fixture: fixture, old: old, prior: fixture.previous.scope,
		binding: relayHostBinding{Project: "pawtalk-012345abcdef", RelayID: fixture.successor.scope.RelayID,
			Generation: fixture.successor.scope.GenerationID, RuntimeID: strings.Repeat("d", 32)},
		secret: sha256.Sum256([]byte("synthetic reset worker key")), nonces: make(map[string]bool)}
	input := relayResetWorkerInput{Binding: host.binding, PreviousRelayID: fixture.previous.scope.RelayID,
		PreviousGeneration: fixture.previous.scope.GenerationID, Head: fixture.approved, Nonce: strings.Repeat("e", 64),
		Key: hex.EncodeToString(host.secret[:])}
	lease := openRelayPayloadTestLease(t, root)
	defer lease.close()
	dirs, err := lease.openGeneration(fixture.previous.scope)
	if err != nil {
		t.Fatal(err)
	}
	writeRelayPayloadTestFile(t, filepath.Join(dirs.broker, "queued-canary"), "synthetic broker bytes")
	writeRelayPayloadTestFile(t, filepath.Join(dirs.attachments, "attachment-canary"), "synthetic attachment bytes")
	writeRelayPayloadTestFile(t, filepath.Join(root, "community-sentinel"), "synthetic Community file")
	return root, host, input
}

func runRelayResetWorkerTest(t *testing.T, root string, host *resetHandshakeTestHost,
	input relayResetWorkerInput, committedBeforeIsolation, acceptIsolation bool,
) ([]string, error) {
	t.Helper()
	stream := &relayResetWorkerTestStream{}
	if err := json.NewEncoder(&stream.input).Encode(input); err != nil {
		t.Fatal(err)
	}
	stream.respond = func(frame relayResetWorkerFrame) (any, error) {
		if lease, err := acquireRelayPayloadLease(root); !errors.Is(err, errRelayPayloadBusy) || lease != nil {
			if lease != nil {
				_ = lease.close()
			}
			t.Fatalf("worker released payload lease during %q: %v", frame.Operation, err)
		}
		switch frame.Operation {
		case "isolated", "complete":
			domain := "pawtalk-relay-reset-" + frame.Operation + "-v1"
			if want := relayResetWorkerReceiptTestMAC(t, domain, host.secret, input); !hmac.Equal([]byte(frame.MAC), []byte(want)) || len(frame.Request) != 0 {
				t.Fatalf("invalid or improperly framed %s receipt", frame.Operation)
			}
			oldScope := relayPayloadTestScopePath(root, host.fixture.previous.scope)
			expectNoRelayPayloadTestPath(t, filepath.Join(oldScope, "active"))
			expectRelayPayloadTestFile(t, filepath.Join(oldScope, "retired", "broker", "queued-canary"), "synthetic broker bytes")
			expectRelayPayloadTestFile(t, filepath.Join(oldScope, "retired", "attachments", "attachment-canary"), "synthetic attachment bytes")
			expectNoRelayPayloadTestPath(t, relayPayloadTestScopePath(root, host.fixture.successor.scope))
			if frame.Operation == "isolated" && !committedBeforeIsolation {
				expectRelayAuthorityCurrent(t, host.fixture.relaySessionTestFixture, host.fixture.previous, host.old, nil)
			}
			if frame.Operation == "isolated" {
				return map[string]bool{"ready": acceptIsolation}, nil
			}
			if !host.finalized {
				t.Fatal("worker emitted completion before host finalization")
			}
			return nil, nil
		case "reset":
			var request relayHostResetRequest
			if err := json.Unmarshal(frame.Request, &request); err != nil || frame.MAC != "" {
				t.Fatalf("invalid reset request frame: %v", err)
			}
			host.fixture.now = time.UnixMilli(request.IssuedAtMS)
			return host.exchange(t.Context(), request)
		case "observe":
			var request relayHostObservationRequest
			if err := json.Unmarshal(frame.Request, &request); err != nil || frame.MAC != "" {
				t.Fatalf("invalid observation request frame: %v", err)
			}
			return host.observe(t.Context(), request)
		default:
			t.Fatalf("unexpected worker frame operation %q", frame.Operation)
			return nil, nil
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err := runRelayResetWorker(ctx, root, &stream.input, stream)
	if stream.pending.Len() != 0 {
		t.Fatal("worker did not end its output frame with a newline")
	}
	leakCheck := openRelayPayloadTestLease(t, root)
	if err := leakCheck.close(); err != nil {
		t.Fatal(err)
	}
	expectRelayPayloadTestFile(t, filepath.Join(root, "community-sentinel"), "synthetic Community file")
	return stream.frames, err
}

func TestRelayResetWorkerIsolatesBeforeSQLAndHoldsLeaseThroughFinalize(t *testing.T) {
	root, host, input := newRelayResetWorkerTestFixture(t)
	frames, err := runRelayResetWorkerTest(t, root, host, input, false, true)
	if err != nil || !slices.Equal(frames, []string{"isolated", "reset", "reset", "observe", "complete"}) ||
		!slices.Equal(host.actions, []string{"authorize", "finalize"}) {
		t.Fatalf("worker reset = %v, frames %v, reset actions %v", err, frames, host.actions)
	}
	expectRelayAuthorityCurrent(t, host.fixture.relaySessionTestFixture, host.fixture.successor, host.fixture.approved, nil)
	expectRelayResetMetadata(t, host.fixture, false)
	input.Nonce = strings.Repeat("f", 64)
	frames, err = runRelayResetWorkerTest(t, root, host, input, true, true)
	if err != nil || !slices.Equal(frames, []string{"isolated", "observe", "complete"}) ||
		!slices.Equal(host.actions, []string{"authorize", "finalize"}) {
		t.Fatalf("already completed retry = %v, frames %v, reset actions %v", err, frames, host.actions)
	}
}

func TestRelayResetWorkerDeniesUnacknowledgedIsolationAndForgedAuthority(t *testing.T) {
	for _, test := range []struct {
		name   string
		ready  bool
		frames []string
	}{
		{"negative isolation reply", false, []string{"isolated"}},
		{"reflected authorization MAC", true, []string{"isolated", "reset"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			root, host, input := newRelayResetWorkerTestFixture(t)
			host.forge = true
			frames, err := runRelayResetWorkerTest(t, root, host, input, false, test.ready)
			if err == nil || !slices.Equal(frames, test.frames) || host.finalized {
				t.Fatalf("unauthorized reset = %v, frames %v", err, frames)
			}
			expectRelayAuthorityCurrent(t, host.fixture.relaySessionTestFixture, host.fixture.previous, host.old, nil)
			expectRelayResetMetadata(t, host.fixture, true)
		})
	}
}

func TestRelayResetWorkerDeniesMalformedInputAndInvalidDatabase(t *testing.T) {
	root, host, input := newRelayResetWorkerTestFixture(t)
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	for _, malformed := range []string{"{\n", strings.Repeat("x", 1<<20) + "\n", string(raw), " " + string(raw) + "\n"} {
		var output bytes.Buffer
		if err := runRelayResetWorker(t.Context(), root, strings.NewReader(malformed), &output); err == nil || output.Len() != 0 {
			t.Fatalf("malformed input produced a worker frame or passed: %v", err)
		}
	}
	expectRelayAuthorityCurrent(t, host.fixture.relaySessionTestFixture, host.fixture.previous, host.old, nil)
	expectRelayResetMetadata(t, host.fixture, true)
	expectRelayPayloadTestFile(t, filepath.Join(relayPayloadTestScopePath(root, host.fixture.previous.scope), "active", "broker", "queued-canary"), "synthetic broker bytes")
	for _, directory := range []string{t.TempDir(), filepath.Join(t.TempDir(), "missing-root")} {
		var output bytes.Buffer
		if err := runRelayResetWorker(t.Context(), directory, bytes.NewReader(append(raw, '\n')), &output); err == nil || output.Len() != 0 {
			t.Fatalf("missing database produced a worker frame or passed: %v", err)
		}
		expectNoRelayPayloadTestPath(t, filepath.Join(directory, membershipDatabaseFile))
	}
	if _, err := host.fixture.store.db.ExecContext(t.Context(), "PRAGMA user_version=999"); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runRelayResetWorker(t.Context(), root, bytes.NewReader(append(raw, '\n')), &output); err == nil || output.Len() != 0 {
		t.Fatalf("unsupported database produced a worker frame or passed: %v", err)
	}
	var version int
	if err := host.fixture.store.db.QueryRowContext(t.Context(), "PRAGMA user_version").Scan(&version); err != nil || version != 999 {
		t.Fatalf("unsupported database was changed: user_version=%d, %v", version, err)
	}
	expectRelayPayloadTestFile(t, filepath.Join(relayPayloadTestScopePath(root, host.fixture.previous.scope), "active", "broker", "queued-canary"), "synthetic broker bytes")
}

func TestRelayResetWorkerCanonicalOptionalRestoreOperation(t *testing.T) {
	_, host, legacy := newRelayResetWorkerTestFixture(t)
	restore := legacy
	restore.RestoreOperation = strings.Repeat("7", 64)
	legacyRaw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []relayResetWorkerInput{legacy, restore} {
		raw, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		if input.RestoreOperation != "" {
			want := string(legacyRaw[:len(legacyRaw)-1]) + `,"restoreOperation":"` + input.RestoreOperation + `"}`
			if string(raw) != want {
				t.Fatal("restore receipt token is not the final canonical field")
			}
		}
		pipe := relayResetWorkerPipe{input: bufio.NewReader(bytes.NewReader(append(raw, '\n')))}
		result, secret, err := pipe.configuration(t.Context())
		input.Key = ""
		if result != input || secret != host.secret || err != nil {
			t.Fatalf("failed to read canonical bootstrap: %v", err)
		}
	}
	for _, extra := range []string{
		`,"restoreOperation":""`, `,"restoreOperation":null`, `,"restoreOperation":7`,
		`,"restoreOperation":"` + strings.Repeat("A", 64) + `"`,
		`,"restoreOperation":"short"`, `,"restoreReceipt":"` + restore.RestoreOperation + `"`,
		`,"restoreOperation":"` + restore.RestoreOperation + `","restoreOperation":"` + restore.RestoreOperation + `"`,
	} {
		pipe := relayResetWorkerPipe{input: bufio.NewReader(strings.NewReader(string(legacyRaw[:len(legacyRaw)-1]) + extra + "}\n"))}
		if _, _, err := pipe.configuration(t.Context()); !errors.Is(err, errRelayResetWorkerProtocol) {
			t.Fatalf("accepted malformed restore bootstrap: %v", err)
		}
	}

	for _, operation := range []string{"isolated", "complete"} {
		var stream bytes.Buffer
		pipe := relayResetWorkerPipe{output: &stream}
		if err := pipe.receipt(t.Context(), restore, host.secret, operation); err != nil {
			t.Fatal(err)
		}
		var receipt relayResetWorkerFrame
		if err := json.Unmarshal(stream.Bytes(), &receipt); err != nil {
			t.Fatal(err)
		}
		domain := "pawtalk-relay-reset-" + operation + "-v1"
		swapped := restore
		swapped.RestoreOperation = strings.Repeat("8", 64)
		if receipt.Operation != operation || receipt.MAC != relayResetWorkerReceiptTestMAC(t, domain, host.secret, restore) ||
			receipt.MAC == relayResetWorkerReceiptTestMAC(t, domain, host.secret, legacy) ||
			receipt.MAC == relayResetWorkerReceiptTestMAC(t, domain, host.secret, swapped) {
			t.Fatalf("receipt %s did not bind the exact restore token", operation)
		}
	}
}

func TestRelayResetWorkerRestoreIsolatesWholeArchiveAndRequiresManagerReadiness(t *testing.T) {
	root, host, input := newRelayResetWorkerTestFixture(t)
	input.RestoreOperation = strings.Repeat("7", 64)
	// The authenticated host anchor and the archive's older SQLite scope can differ.
	input.PreviousRelayID = strings.Repeat("a", 64)
	input.PreviousGeneration = strings.Repeat("b", 64)
	archiveScope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("8", 64), GenerationID: strings.Repeat("9", 64)}
	lease := openRelayPayloadTestLease(t, root)
	dirs, err := lease.openGeneration(archiveScope)
	if err != nil {
		t.Fatal(err)
	}
	writeRelayPayloadTestFile(t, filepath.Join(dirs.broker, "archive-canary"), "unrelated archive bytes")
	if err := lease.close(); err != nil {
		t.Fatal(err)
	}
	targetName, err := relayPayloadScopeName(host.fixture.successor.scope)
	if err != nil {
		t.Fatal(err)
	}
	archiveName, err := relayPayloadScopeName(archiveScope)
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(root, relayRetiredPayloadPrefix+input.Head.Operation+"-"+targetName)
	for _, reply := range []any{nil, map[string]bool{"ready": false}} {
		stream := &relayResetWorkerTestStream{}
		if err := json.NewEncoder(&stream.input).Encode(input); err != nil {
			t.Fatal(err)
		}
		stream.respond = func(frame relayResetWorkerFrame) (any, error) {
			if frame.Operation != "isolated" ||
				frame.MAC != relayResetWorkerReceiptTestMAC(t, "pawtalk-relay-reset-isolated-v1", host.secret, input) {
				t.Fatalf("unexpected pre-readiness receipt: %q", frame.Operation)
			}
			expectNoRelayPayloadTestPath(t, filepath.Join(root, relayPayloadDirectory))
			expectNoRelayPayloadTestPath(t, filepath.Join(marker, targetName))
			expectRelayPayloadTestFile(t, filepath.Join(marker, archiveName, "active", "broker", "archive-canary"), "unrelated archive bytes")
			return reply, nil
		}
		if err := runRelayResetWorker(t.Context(), root, &stream.input, stream); !errors.Is(err, errRelayResetWorkerProtocol) ||
			!slices.Equal(stream.frames, []string{"isolated"}) {
			t.Fatalf("restore without affirmative readiness: %v, frames %v", err, stream.frames)
		}
		expectRelayAuthorityCurrent(t, host.fixture.relaySessionTestFixture, host.fixture.previous, host.old, nil)
		expectRelayResetMetadata(t, host.fixture, true)
	}
	expectRelayPayloadTestFile(t, filepath.Join(root, "community-sentinel"), "synthetic Community file")
}
