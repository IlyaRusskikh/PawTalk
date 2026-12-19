package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayDenyBootstrapLimit = 16 << 20

type relayDenyBootstrapFrame struct {
	Version int                    `json:"version"`
	Binding relayHostBinding       `json:"binding"`
	Head    relayHostAuthorityHead `json:"head"`
	Nonce   string                 `json:"nonce"`
	Key     string                 `json:"key,omitempty"`
	Digest  string                 `json:"policyDigest,omitempty"`
	Rows    [][4]any               `json:"rows"`
	MAC     string                 `json:"mac"`
}

func runStandaloneRelayDenyBootstrapWorker() error {
	return runStandaloneRelayDenyBootstrapWorkerIO(stateDir(), os.Stdin, os.Stdout)
}

func runStandaloneRelayDenyBootstrapWorkerIO(dataDir string, input io.Reader, output io.Writer) error {
	// This one-shot protocol requires stdin EOF after its authenticated frame.
	// The managed Server lifetime treats EOF as shutdown, which would cancel
	// the SQLite read before the worker can produce its response.
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelayDenyBootstrapWorker(ctx, dataDir, input, output)
}

// The Manager launches this worker only against the stopped, read-only exact
// Server volume. The host checks its retained clean anchor both before and
// after this exchange; a Server snapshot alone never provisions host policy.
func runRelayDenyBootstrapWorker(ctx context.Context, dataDir string, input io.Reader, output io.Writer) error {
	reader := bufio.NewReaderSize(input, relayResetWorkerLimit+1)
	line, err := reader.ReadSlice('\n')
	if err != nil || len(line) > relayResetWorkerLimit || ctx.Err() != nil {
		return errRelayDenyPolicyWire
	}
	var extra [1]byte
	if n, err := reader.Read(extra[:]); n != 0 || err != io.EOF {
		return errRelayDenyPolicyWire
	}
	object, err := decodeRelayDenyPolicyObject(bytes.TrimSuffix(line, []byte{'\n'}),
		"version", "binding", "head", "nonce", "key", "mac")
	if err != nil {
		return err
	}
	var request relayDenyBootstrapFrame
	if err := json.Unmarshal(bytes.TrimSuffix(line, []byte{'\n'}), &request); err != nil ||
		request.Version != 1 || !request.Binding.valid() || !request.Head.valid() ||
		!validHexID(request.Nonce, 64) || !validHexID(request.Key, 64) || !validHexID(request.MAC, 64) {
		return errRelayDenyPolicyWire
	}
	if _, err := decodeRelayDenyPolicyObject(object["binding"], "project", "relayId", "generation", "runtimeId"); err != nil {
		return err
	}
	if _, err := decodeRelayDenyPolicyObject(object["head"], "revision", "operation", "digest"); err != nil {
		return err
	}
	var secret [32]byte
	decoded, _ := hex.DecodeString(request.Key)
	copy(secret[:], decoded)
	clear(decoded)
	defer clear(secret[:])
	if secret == [32]byte{} {
		return errRelayDenyPolicyWire
	}
	fields := []string{"pawtalk-relay-deny-policy-bootstrap-request-v1", request.Binding.Project,
		request.Binding.RelayID, request.Binding.Generation, request.Binding.RuntimeID, request.Nonce,
		"1", strconv.FormatInt(request.Head.Revision, 10), request.Head.Operation, request.Head.Digest}
	want, err := relayHostMAC(secret, fields...)
	proof, proofErr := hex.DecodeString(request.MAC)
	if err != nil || proofErr != nil || !hmac.Equal(want, proof) {
		return errRelayDenyPolicyWire
	}
	path := filepath.Join(dataDir, membershipDatabaseFile)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("deny export database path: %w", errRelayServerAuthorityMismatch)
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
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("deny export database read: %w", errRelayServerAuthorityMismatch)
	}
	if version != membershipSchemaVersion && version != protectedDataSchemaVersion && version != protectedStandaloneSchemaVersion {
		return fmt.Errorf("deny export database schema %d: %w", version, errRelayServerAuthorityMismatch)
	}
	scope := relaypolicy.FriendCodeScope{RelayID: request.Binding.RelayID, GenerationID: request.Binding.Generation}
	authority := relayAuthorityDatabase{db: db, scope: scope, maxRows: relayStartupMaxAuthorityRows}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	head, err := authority.current(ctx, tx)
	if err != nil || head != request.Head {
		return fmt.Errorf("deny export authority head: %w", errRelayServerAuthorityMismatch)
	}
	projection, digest, err := readRelayDenyPolicyRows(ctx, tx, relayStartupMaxAuthorityRows)
	if err != nil {
		return err
	}
	encodedRows := make([][4]any, len(projection))
	for i, row := range projection {
		encodedRows[i] = [4]any{row.ProfileID, row.Banned, row.Revision, row.ChangedAtMS}
	}
	canonicalRows, err := json.Marshal(encodedRows)
	if err != nil || len(canonicalRows) > 12_000_000 {
		return errRelayDenyPolicyWire
	}
	if err := tx.Commit(); err != nil || ctx.Err() != nil {
		return errRelayDenyPolicyWire
	}
	response := relayDenyBootstrapFrame{Version: 1, Binding: request.Binding, Head: request.Head,
		Nonce: request.Nonce, Digest: digest, Rows: encodedRows}
	responseFields := append([]string{"pawtalk-relay-deny-policy-bootstrap-response-v1"}, fields[1:]...)
	responseFields = append(responseFields, digest)
	mac, err := relayHostMAC(secret, responseFields...)
	if err != nil {
		return err
	}
	response.MAC = hex.EncodeToString(mac)
	encoded, err := json.Marshal(response)
	if err != nil || len(encoded)+1 > relayDenyBootstrapLimit {
		return errRelayDenyPolicyWire
	}
	encoded = append(encoded, '\n')
	_, err = io.Copy(output, bytes.NewReader(encoded))
	return err
}
