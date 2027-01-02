package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayPreacceptPlanFrameLimit = 4096
const relayV2BudgetFrameLimit = 8192
const relayV2BudgetPlanRequestDomain = "pawtalk-relay-v2-budget-plan-request-v1"
const relayV2BudgetPlanResponseDomain = "pawtalk-relay-v2-budget-plan-response-v1"
const relayF7LeaseMarkerPlanRequestDomain = "pawtalk-relay-f7-lease-marker-plan-request-v1"
const relayF7LeaseMarkerPlanResponseDomain = "pawtalk-relay-f7-lease-marker-plan-response-v1"

const relayPreacceptPlanRequestDomain = "pawtalk-relay-preaccept-plan-request-v1"
const relayPreacceptPlanResponseDomain = "pawtalk-relay-preaccept-plan-response-v1"

type relayPreacceptPlanFrame struct {
	Version      int                     `json:"version"`
	Binding      relayHostBinding        `json:"binding"`
	Head         relayHostAuthorityHead  `json:"head"`
	Operation    string                  `json:"operation"`
	Nonce        string                  `json:"nonce"`
	Key          string                  `json:"key,omitempty"`
	Successor    *relayHostAuthorityHead `json:"successor,omitempty"`
	Policy       json.RawMessage         `json:"policy,omitempty"`
	PolicyDigest string                  `json:"policyDigest,omitempty"`
	MAC          string                  `json:"mac"`
}

func relayPreacceptPlanFields(frame relayPreacceptPlanFrame) []string {
	fields := []string{frame.Binding.Project, frame.Binding.RelayID, frame.Binding.Generation,
		frame.Binding.RuntimeID, frame.Nonce, "1", strconv.FormatInt(frame.Head.Revision, 10),
		frame.Head.Operation, frame.Head.Digest, frame.Operation}
	if frame.PolicyDigest != "" {
		fields = append(fields, frame.PolicyDigest)
	}
	return fields
}

func runStandaloneRelayPreacceptPlanWorker() error {
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelayPreacceptPlanWorker(ctx, stateDir(), os.Stdin, os.Stdout)
}

func runStandaloneRelayDecisionPlanWorker() error {
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelayDecisionPlanWorker(ctx, stateDir(), os.Stdin, os.Stdout)
}

func runStandaloneRelaySuccessorPreKeyPlanWorker() error {
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelaySuccessorPreKeyPlanWorker(ctx, stateDir(), os.Stdin, os.Stdout)
}

func runRelaySuccessorPreKeyPlanWorker(ctx context.Context, dataDir string, input io.Reader, output io.Writer) error {
	return runRelayMigrationPlanWorker(ctx, dataDir, input, output, 6)
}

func runStandaloneRelayV2BudgetPlanWorker() error {
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelayV2BudgetPlanWorker(ctx, stateDir(), os.Stdin, os.Stdout)
}

func runRelayV2BudgetPlanWorker(ctx context.Context, dataDir string, input io.Reader, output io.Writer) error {
	return runRelayMigrationPlanWorker(ctx, dataDir, input, output, 7)
}

func runStandaloneRelayF7LeaseMarkerPlanWorker() error {
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelayMigrationPlanWorker(ctx, stateDir(), os.Stdin, os.Stdout, 8)
}

func runRelayDecisionPlanWorker(ctx context.Context, dataDir string, input io.Reader, output io.Writer) error {
	return runRelayMigrationPlanWorker(ctx, dataDir, input, output, 5)
}

// The volume is mounted read-only and the worker returns only a prospective
// head. It cannot issue a capability, prepare Host authority, or migrate SQL.
func runRelayPreacceptPlanWorker(ctx context.Context, dataDir string, input io.Reader, output io.Writer) error {
	return runRelayMigrationPlanWorker(ctx, dataDir, input, output, 4)
}

func runRelayMigrationPlanWorker(ctx context.Context, dataDir string, input io.Reader, output io.Writer, target int) error {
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
	keys := []string{"version", "binding", "head", "operation", "nonce", "key", "mac"}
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
	var request relayPreacceptPlanFrame
	if json.Unmarshal(payload, &request) != nil || request.Version != 1 || !request.Binding.valid() ||
		!request.Head.valid() || !validHexID(request.Operation, 64) || !validHexID(request.Nonce, 64) ||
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
	requestDomain, responseDomain := relayPreacceptPlanRequestDomain, relayPreacceptPlanResponseDomain
	if target == 5 {
		requestDomain, responseDomain = relayDecisionPlanRequestDomain, relayDecisionPlanResponseDomain
	} else if target == 6 {
		requestDomain, responseDomain = relaySuccessorPreKeyPlanRequestDomain, relaySuccessorPreKeyPlanResponseDomain
	} else if target == 7 {
		requestDomain, responseDomain = relayV2BudgetPlanRequestDomain, relayV2BudgetPlanResponseDomain
	} else if target == 8 {
		requestDomain, responseDomain = relayF7LeaseMarkerPlanRequestDomain, relayF7LeaseMarkerPlanResponseDomain
	} else if target != 4 {
		return errRelayServerAuthorityMismatch
	}
	want, err := relayHostMAC(secret, append([]string{requestDomain}, relayPreacceptPlanFields(request)...)...)
	proof, proofErr := hex.DecodeString(request.MAC)
	if err != nil || proofErr != nil || !hmac.Equal(want, proof) {
		return errRelayServerAuthorityMismatch
	}
	path := filepath.Join(dataDir, membershipDatabaseFile)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return errRelayServerAuthorityMismatch
	}
	release, err := pinRelayDenyBootstrapSource(dataDir, path)
	if err != nil {
		return err
	}
	defer release()
	db, err := openMembershipReadOnly(path)
	if err != nil {
		return err
	}
	defer db.Close()
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil ||
		version != membershipSchemaVersion && version != protectedDataSchemaVersion && version != protectedStandaloneSchemaVersion {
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
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var successor relayHostAuthorityHead
	if target == 5 {
		authority.protocol = 4
		successor, err = authority.planRelayDecisionHeadMigration(ctx, tx, request.Head, request.Operation)
	} else if target == 6 {
		authority.protocol = 5
		successor, err = authority.planRelaySuccessorPreKeyMigration(ctx, tx, request.Head, request.Operation)
	} else if target == 7 {
		authority.protocol = 6
		successor, err = authority.planRelayV2BudgetMigration(ctx, tx, request.Head, request.Operation, approved)
	} else if target == 8 {
		authority.protocol = 7
		successor, err = authority.planFriendDecisionV7LeaseMarkerMigration(ctx, tx, request.Head, request.Operation)
	} else {
		successor, err = authority.planRelayPreacceptMigration(ctx, tx, request.Head, request.Operation)
	}
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil || ctx.Err() != nil {
		return errRelayServerAuthorityMismatch
	}
	response := relayPreacceptPlanFrame{Version: 1, Binding: request.Binding, Head: request.Head,
		Operation: request.Operation, Nonce: request.Nonce, Successor: &successor, PolicyDigest: request.PolicyDigest}
	fields := append(relayPreacceptPlanFields(response), strconv.FormatInt(successor.Revision, 10),
		successor.Operation, successor.Digest)
	mac, err := relayHostMAC(secret, append([]string{responseDomain}, fields...)...)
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
