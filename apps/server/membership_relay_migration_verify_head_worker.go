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
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayPreacceptVerifyHeadRequestDomain = "pawtalk-relay-preaccept-verify-head-request-v1"
const relayPreacceptVerifyHeadResponseDomain = "pawtalk-relay-preaccept-verify-head-response-v1"
const relayDecisionVerifyHeadRequestDomain = "pawtalk-relay-decision-verify-head-request-v1"
const relayDecisionVerifyHeadResponseDomain = "pawtalk-relay-decision-verify-head-response-v1"
const relaySuccessorPreKeyVerifyHeadRequestDomain = "pawtalk-relay-successor-prekey-verify-head-request-v1"
const relaySuccessorPreKeyVerifyHeadResponseDomain = "pawtalk-relay-successor-prekey-verify-head-response-v1"
const relayV2BudgetVerifyHeadRequestDomain = "pawtalk-relay-v2-budget-verify-head-request-v1"
const relayV2BudgetVerifyHeadResponseDomain = "pawtalk-relay-v2-budget-verify-head-response-v1"
const relayF7LeaseMarkerVerifyHeadRequestDomain = "pawtalk-relay-f7-lease-marker-verify-head-request-v1"
const relayF7LeaseMarkerVerifyHeadResponseDomain = "pawtalk-relay-f7-lease-marker-verify-head-response-v1"

func runStandaloneRelayV2BudgetVerifyHeadWorker() error {
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelayMigrationVerifyHeadWorker(ctx, stateDir(), os.Stdin, os.Stdout, 7)
}

func runStandaloneRelayF7LeaseMarkerVerifyHeadWorker() error {
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelayMigrationVerifyHeadWorker(ctx, stateDir(), os.Stdin, os.Stdout, 8)
}

func runStandaloneRelayPreacceptVerifyHeadWorker() error {
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelayMigrationVerifyHeadWorker(ctx, stateDir(), os.Stdin, os.Stdout, 4)
}

func runStandaloneRelayDecisionVerifyHeadWorker() error {
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelayMigrationVerifyHeadWorker(ctx, stateDir(), os.Stdin, os.Stdout, 5)
}

func runStandaloneRelaySuccessorPreKeyVerifyHeadWorker() error {
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelayMigrationVerifyHeadWorker(ctx, stateDir(), os.Stdin, os.Stdout, 6)
}

// This worker only verifies the stopped database after Host FINALIZE. It must
// never replay a commit against an older volume to make a rollback look current.
func runRelayMigrationVerifyHeadWorker(ctx context.Context, dataDir string, input io.Reader, output io.Writer,
	protocol int) error {
	if protocol != 4 && protocol != 5 && protocol != 6 && protocol != 7 && protocol != 8 {
		return errRelayServerAuthorityMismatch
	}
	reader := bufio.NewReaderSize(input, relayPreacceptPlanFrameLimit+1)
	line, err := reader.ReadSlice('\n')
	if err != nil || len(line) > relayPreacceptPlanFrameLimit || ctx.Err() != nil {
		return errRelayServerAuthorityMismatch
	}
	var extra [1]byte
	if n, err := reader.Read(extra[:]); n != 0 || err != io.EOF {
		return errRelayServerAuthorityMismatch
	}
	payload := bytes.TrimSuffix(line, []byte{'\n'})
	object, err := decodeRelayDenyPolicyObject(payload,
		"version", "binding", "head", "operation", "nonce", "key", "mac")
	if err != nil {
		return err
	}
	if _, err := decodeRelayDenyPolicyObject(object["binding"],
		"project", "relayId", "generation", "runtimeId"); err != nil {
		return err
	}
	if _, err := decodeRelayDenyPolicyObject(object["head"],
		"revision", "operation", "digest"); err != nil {
		return err
	}
	var request relayPreacceptPlanFrame
	if json.Unmarshal(payload, &request) != nil || request.Version != 1 ||
		!request.Binding.valid() || !request.Head.valid() ||
		request.Operation != request.Head.Operation || request.Successor != nil ||
		!validHexID(request.Nonce, 64) || !validHexID(request.Key, 64) ||
		!validHexID(request.MAC, 64) {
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
	requestDomain, responseDomain := relayPreacceptVerifyHeadRequestDomain, relayPreacceptVerifyHeadResponseDomain
	if protocol == 5 {
		requestDomain, responseDomain = relayDecisionVerifyHeadRequestDomain, relayDecisionVerifyHeadResponseDomain
	} else if protocol == 6 {
		requestDomain, responseDomain = relaySuccessorPreKeyVerifyHeadRequestDomain, relaySuccessorPreKeyVerifyHeadResponseDomain
	} else if protocol == 7 {
		requestDomain, responseDomain = relayV2BudgetVerifyHeadRequestDomain, relayV2BudgetVerifyHeadResponseDomain
	} else if protocol == 8 {
		requestDomain, responseDomain = relayF7LeaseMarkerVerifyHeadRequestDomain, relayF7LeaseMarkerVerifyHeadResponseDomain
	}
	want, err := relayHostMAC(secret, append([]string{requestDomain}, relayPreacceptPlanFields(request)...)...)
	proof, decodeErr := hex.DecodeString(request.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(want, proof) {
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
	if db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version) != nil ||
		version != protectedDataSchemaVersion && version != protectedStandaloneSchemaVersion {
		return errRelayServerAuthorityMismatch
	}
	authority := relayAuthorityDatabase{db: db, protocol: protocol,
		scope: relaypolicy.FriendCodeScope{RelayID: request.Binding.RelayID,
			GenerationID: request.Binding.Generation}, maxRows: relayStartupMaxAuthorityRows}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, err := authority.current(ctx, tx)
	if err != nil || current != request.Head {
		return errRelayServerAuthorityMismatch
	}
	if tx.Commit() != nil || ctx.Err() != nil {
		return errRelayServerAuthorityMismatch
	}
	response := relayPreacceptPlanFrame{Version: 1, Binding: request.Binding,
		Head: request.Head, Operation: request.Operation, Nonce: request.Nonce}
	mac, err := relayHostMAC(secret, append([]string{responseDomain}, relayPreacceptPlanFields(response)...)...)
	if err != nil {
		return err
	}
	response.MAC = hex.EncodeToString(mac)
	encoded, err := json.Marshal(response)
	if err != nil || len(encoded)+1 > relayPreacceptPlanFrameLimit {
		return errRelayServerAuthorityMismatch
	}
	_, err = io.Copy(output, bytes.NewReader(append(encoded, '\n')))
	return err
}
