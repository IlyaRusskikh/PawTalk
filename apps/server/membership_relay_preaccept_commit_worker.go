package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayPreacceptCommitRequestDomain = "pawtalk-relay-preaccept-commit-request-v1"
const relayPreacceptCommitResponseDomain = "pawtalk-relay-preaccept-commit-response-v1"
const relayV2BudgetCommitRequestDomain = "pawtalk-relay-v2-budget-commit-request-v1"
const relayV2BudgetCommitResponseDomain = "pawtalk-relay-v2-budget-commit-response-v1"
const relayF7LeaseMarkerCommitRequestDomain = "pawtalk-relay-f7-lease-marker-commit-request-v1"
const relayF7LeaseMarkerCommitResponseDomain = "pawtalk-relay-f7-lease-marker-commit-response-v1"

func relayPreacceptCommitFields(frame relayPreacceptPlanFrame) []string {
	fields := relayPreacceptPlanFields(frame)
	if frame.Successor != nil {
		fields = append(fields, strconv.FormatInt(frame.Successor.Revision, 10),
			frame.Successor.Operation, frame.Successor.Digest)
	}
	return fields
}

func runStandaloneRelayPreacceptCommitWorker() error {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		return errRelayServerAuthorityMismatch
	}
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelayPreacceptCommitWorker(ctx, stateDir(), os.Stdin, os.Stdout)
}

func runStandaloneRelayDecisionCommitWorker() error {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		return errRelayServerAuthorityMismatch
	}
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelayDecisionCommitWorker(ctx, stateDir(), os.Stdin, os.Stdout)
}

func runStandaloneRelaySuccessorPreKeyCommitWorker() error {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		return errRelayServerAuthorityMismatch
	}
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelaySuccessorPreKeyCommitWorker(ctx, stateDir(), os.Stdin, os.Stdout)
}

func runRelaySuccessorPreKeyCommitWorker(ctx context.Context, dataDir string, input io.Reader, output io.Writer) error {
	return runRelayMigrationCommitWorker(ctx, dataDir, input, output, 6)
}

func runStandaloneRelayV2BudgetCommitWorker() error {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		return errRelayServerAuthorityMismatch
	}
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelayV2BudgetCommitWorker(ctx, stateDir(), os.Stdin, os.Stdout)
}

func runRelayV2BudgetCommitWorker(ctx context.Context, dataDir string, input io.Reader, output io.Writer) error {
	return runRelayMigrationCommitWorker(ctx, dataDir, input, output, 7)
}

func runStandaloneRelayF7LeaseMarkerCommitWorker() error {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		return errRelayServerAuthorityMismatch
	}
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelayMigrationCommitWorker(ctx, stateDir(), os.Stdin, os.Stdout, 8)
}

func runRelayDecisionCommitWorker(ctx context.Context, dataDir string, input io.Reader, output io.Writer) error {
	return runRelayMigrationCommitWorker(ctx, dataDir, input, output, 5)
}

func runRelayPreacceptCommitWorker(ctx context.Context, dataDir string, input io.Reader, output io.Writer) error {
	return runRelayMigrationCommitWorker(ctx, dataDir, input, output, 4)
}

func runRelayMigrationCommitWorker(ctx context.Context, dataDir string, input io.Reader, output io.Writer, target int) error {
	limit := relayPreacceptPlanFrameLimit
	if target == 7 {
		limit = relayV2BudgetFrameLimit
	}
	reader := bufio.NewReaderSize(input, limit+1)
	line, err := reader.ReadSlice('\n')
	if err != nil || len(line) > limit || ctx.Err() != nil {
		return errRelayServerAuthorityMismatch
	}
	var extra [1]byte
	if n, err := reader.Read(extra[:]); n != 0 || err != io.EOF {
		return errRelayServerAuthorityMismatch
	}
	payload := bytes.TrimSuffix(line, []byte{'\n'})
	keys := []string{"version", "binding", "head", "operation", "nonce", "key", "successor", "mac"}
	if target == 7 {
		keys = append(keys, "policy", "policyDigest")
	}
	object, err := decodeRelayDenyPolicyObject(payload, keys...)
	if err != nil {
		return err
	}
	if _, err := decodeRelayDenyPolicyObject(object["binding"], "project", "relayId", "generation", "runtimeId"); err != nil {
		return err
	}
	if _, err := decodeRelayDenyPolicyObject(object["head"], "revision", "operation", "digest"); err != nil {
		return err
	}
	if _, err := decodeRelayDenyPolicyObject(object["successor"], "revision", "operation", "digest"); err != nil {
		return err
	}
	var request relayPreacceptPlanFrame
	if json.Unmarshal(payload, &request) != nil || request.Version != 1 || !request.Binding.valid() ||
		!request.Head.valid() || request.Successor == nil || !request.Successor.valid() ||
		request.Successor.Revision != request.Head.Revision+1 || request.Successor.Operation != request.Operation ||
		!validHexID(request.Operation, 64) || !validHexID(request.Nonce, 64) ||
		!validHexID(request.Key, 64) || !validHexID(request.MAC, 64) {
		return errRelayServerAuthorityMismatch
	}
	if target == 7 {
		if !validHexID(request.PolicyDigest, 64) || len(request.Policy) == 0 {
			return errRelayServerAuthorityMismatch
		}
	} else if request.PolicyDigest != "" || len(request.Policy) != 0 {
		return errRelayServerAuthorityMismatch
	}
	var secret [32]byte
	decoded, _ := hex.DecodeString(request.Key)
	copy(secret[:], decoded)
	clear(decoded)
	defer clear(secret[:])
	if secret == [32]byte{} {
		return errRelayServerAuthorityMismatch
	}
	proof, _ := hex.DecodeString(request.MAC)
	requestDomain, responseDomain := relayPreacceptCommitRequestDomain, relayPreacceptCommitResponseDomain
	if target == 5 {
		requestDomain, responseDomain = relayDecisionCommitRequestDomain, relayDecisionCommitResponseDomain
	} else if target == 6 {
		requestDomain, responseDomain = relaySuccessorPreKeyCommitRequestDomain, relaySuccessorPreKeyCommitResponseDomain
	} else if target == 7 {
		requestDomain, responseDomain = relayV2BudgetCommitRequestDomain, relayV2BudgetCommitResponseDomain
	} else if target == 8 {
		requestDomain, responseDomain = relayF7LeaseMarkerCommitRequestDomain, relayF7LeaseMarkerCommitResponseDomain
	} else if target != 4 {
		return errRelayServerAuthorityMismatch
	}
	want, err := relayHostMAC(secret, append([]string{requestDomain}, relayPreacceptCommitFields(request)...)...)
	if err != nil || !hmac.Equal(want, proof) {
		return errRelayServerAuthorityMismatch
	}
	path := filepath.Join(dataDir, membershipDatabaseFile)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return errRelayServerAuthorityMismatch
	}
	release, err := pinRelayMigrationCommitSource(dataDir, path)
	if err != nil {
		return err
	}
	defer release()
	db, err := openExistingMembershipDatabase(path, url.Values{
		"mode": {"rw"}, "_txlock": {"immediate"}, "_pragma": {"foreign_keys(1)", "busy_timeout(5000)"},
	})
	if err != nil {
		return err
	}
	defer db.Close()
	var mode string
	if err := db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode); err != nil {
		return errRelayServerAuthorityMismatch
	}
	setting := `PRAGMA synchronous=EXTRA`
	wantSync := 3
	if mode == "wal" {
		setting = `PRAGMA synchronous=FULL`
		wantSync = 2
	} else if mode != "delete" && mode != "truncate" && mode != "persist" {
		return errRelayServerAuthorityMismatch
	}
	if _, err := db.ExecContext(ctx, setting); err != nil {
		return err
	}
	var synchronous, version int
	if db.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&synchronous) != nil || synchronous < wantSync ||
		db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version) != nil ||
		version != protectedDataSchemaVersion && version != protectedStandaloneSchemaVersion {
		return errRelayServerAuthorityMismatch
	}
	scope := relaypolicy.FriendCodeScope{RelayID: request.Binding.RelayID, GenerationID: request.Binding.Generation}
	var approved relaypolicy.DeviceMailboxBudgetSplitApproval
	if target == 7 {
		approved, err = parseRelayV2BudgetPolicy(request.Policy, request.PolicyDigest, scope)
		if err != nil {
			return err
		}
	}
	authority := relayAuthorityDatabase{db: db, scope: scope, maxRows: relayStartupMaxAuthorityRows}
	if target == 5 {
		authority.protocol = 4
		err = authority.commitPreparedRelayDecisionHeadMigration(ctx, request.Head, *request.Successor)
	} else if target == 6 {
		authority.protocol = 5
		err = authority.commitPreparedRelaySuccessorPreKeyMigration(ctx, request.Head, *request.Successor)
	} else if target == 7 {
		authority.protocol = 6
		err = authority.commitPreparedRelayV2BudgetMigration(ctx, request.Head, *request.Successor, approved)
	} else if target == 8 {
		authority.protocol = 7
		err = authority.commitPreparedFriendDecisionV7LeaseMarkerMigration(ctx, request.Head, *request.Successor)
	} else {
		err = authority.commitPreparedRelayPreacceptMigration(ctx, request.Head, *request.Successor)
	}
	if err != nil {
		return err
	}
	response := relayPreacceptPlanFrame{Version: 1, Binding: request.Binding, Head: request.Head,
		Operation: request.Operation, Nonce: request.Nonce, Successor: request.Successor, PolicyDigest: request.PolicyDigest}
	mac, err := relayHostMAC(secret, append([]string{responseDomain}, relayPreacceptCommitFields(response)...)...)
	if err != nil {
		return err
	}
	response.MAC = hex.EncodeToString(mac)
	encoded, err := json.Marshal(response)
	if err != nil || len(encoded)+1 > limit {
		return errRelayServerAuthorityMismatch
	}
	_, err = io.Copy(output, bytes.NewReader(append(encoded, '\n')))
	return err
}
