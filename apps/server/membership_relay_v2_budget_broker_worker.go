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

const relayV2BudgetBrokerRequestDomain = "pawtalk-relay-v2-budget-broker-request-v1"
const relayV2BudgetBrokerResponseDomain = "pawtalk-relay-v2-budget-broker-response-v1"

type relayV2BudgetBrokerFrame struct {
	relayPreacceptPlanFrame
	MaxEnvelopeBytes string `json:"maxEnvelopeBytes"`
}

func relayV2BudgetBrokerFields(frame relayV2BudgetBrokerFrame) []string {
	return append(relayPreacceptCommitFields(frame.relayPreacceptPlanFrame), frame.MaxEnvelopeBytes)
}

func runStandaloneRelayV2BudgetBrokerWorkerWithPayload(open relayV2BudgetOpenPayload) error {
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelayV2BudgetBrokerWorkerWithPayload(ctx, stateDir(), os.Stdin, os.Stdout, open)
}

type relayV2BudgetOpenPayload func(string, relayHostBinding) (string, func(), error)

// Host calls this only after a durable F7 PREPARED marker and the exact SQL
// commit receipt. The worker does not FINALIZE Host authority or start Relay.
func runRelayV2BudgetBrokerWorker(ctx context.Context, dataDir string, input io.Reader, output io.Writer) error {
	return runRelayV2BudgetBrokerWorkerWithPayload(ctx, dataDir, input, output, openStoppedRelayV2BrokerPayload)
}

func runRelayV2BudgetBrokerWorkerWithPayload(ctx context.Context, dataDir string, input io.Reader,
	output io.Writer, open relayV2BudgetOpenPayload) error {
	if open == nil {
		return errRelayServerAuthorityMismatch
	}
	reader := bufio.NewReaderSize(input, relayV2BudgetFrameLimit+1)
	line, err := reader.ReadSlice('\n')
	if err != nil || len(line) > relayV2BudgetFrameLimit || ctx.Err() != nil {
		return errRelayServerAuthorityMismatch
	}
	var extra [1]byte
	if n, err := reader.Read(extra[:]); n != 0 || err != io.EOF {
		return errRelayServerAuthorityMismatch
	}
	payload := bytes.TrimSuffix(line, []byte{'\n'})
	object, err := decodeRelayDenyPolicyObject(payload, "version", "binding", "head", "operation",
		"nonce", "key", "successor", "policy", "policyDigest", "maxEnvelopeBytes", "mac")
	if err != nil {
		return err
	}
	if _, err := decodeRelayDenyPolicyObject(object["binding"], "project", "relayId", "generation", "runtimeId"); err != nil {
		return err
	}
	for _, key := range []string{"head", "successor"} {
		if _, err := decodeRelayDenyPolicyObject(object[key], "revision", "operation", "digest"); err != nil {
			return err
		}
	}
	var request relayV2BudgetBrokerFrame
	if json.Unmarshal(payload, &request) != nil || request.Version != 1 || !request.Binding.valid() ||
		!request.Head.valid() || request.Successor == nil || !request.Successor.valid() ||
		request.Successor.Revision != request.Head.Revision+1 || request.Successor.Operation != request.Operation ||
		!validHexID(request.Operation, 64) || !validHexID(request.Nonce, 64) ||
		!validHexID(request.Key, 64) || !validHexID(request.MAC, 64) ||
		!validHexID(request.PolicyDigest, 64) || len(request.Policy) == 0 {
		return errRelayServerAuthorityMismatch
	}
	maxEnvelope, err := relayV2Decimal(request.MaxEnvelopeBytes)
	if err != nil || maxEnvelope > relayBrokerEnvelopeCeiling {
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
	want, err := relayHostMAC(secret, append([]string{relayV2BudgetBrokerRequestDomain}, relayV2BudgetBrokerFields(request)...)...)
	proof, proofErr := hex.DecodeString(request.MAC)
	if err != nil || proofErr != nil || !hmac.Equal(want, proof) {
		return errRelayServerAuthorityMismatch
	}
	scope := relaypolicy.FriendCodeScope{RelayID: request.Binding.RelayID, GenerationID: request.Binding.Generation}
	approved, err := parseRelayV2BudgetPolicy(request.Policy, request.PolicyDigest, scope)
	if err != nil {
		return err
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
	defer func() {
		if release != nil {
			release()
		}
	}()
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
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	authority := relayAuthorityDatabase{db: db, scope: scope, protocol: 7, maxRows: relayStartupMaxAuthorityRows}
	current, err := authority.current(ctx, tx)
	if err != nil || current != *request.Successor {
		return errRelayServerAuthorityMismatch
	}
	var first relaypolicy.FirstContactBrokerBudget
	if err := tx.QueryRowContext(ctx, `SELECT max_envelope_bytes,max_reserved_bytes,max_reservations,
		max_retained_reservations,resolutions FROM relay_first_contact_broker_budget
		WHERE relay_id=? AND generation_id=?`, scope.RelayID, scope.GenerationID).Scan(
		&first.MaxEnvelopeBytes, &first.MaxReservedBytes, &first.MaxReservations,
		&first.MaxRetainedReservations, &first.Resolutions); err != nil {
		return errRelayServerAuthorityMismatch
	}
	pinned, err := relaypolicy.InspectFirstContactBrokerBudget(ctx, tx, scope, first)
	if err != nil || !pinned {
		return errRelayServerAuthorityMismatch
	}
	if err := tx.Commit(); err != nil || ctx.Err() != nil {
		return errRelayServerAuthorityMismatch
	}
	// Linux uses the same exclusive room lease for the source pin and the
	// broker directory. Transfer it only after the SQL read, then verify the
	// same database object under the broker lease before touching JetStream.
	release()
	release = nil
	brokerDir, closeLease, err := open(dataDir, request.Binding)
	if err != nil {
		return err
	}
	defer closeLease()
	currentFile, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, currentFile) {
		return errRelayServerAuthorityMismatch
	}
	if err := verifyStoppedRelayV2BrokerSQL(ctx, db, authority, *request.Successor, first); err != nil {
		return err
	}
	if err := prepareStoppedRelayV2Broker(ctx, brokerDir, scope, approved, maxEnvelope, first); err != nil {
		return err
	}
	if err := verifyStoppedRelayV2BrokerSQL(ctx, db, authority, *request.Successor, first); err != nil {
		return err
	}
	response := relayV2BudgetBrokerFrame{relayPreacceptPlanFrame: relayPreacceptPlanFrame{
		Version: 1, Binding: request.Binding, Head: request.Head, Operation: request.Operation,
		Nonce: request.Nonce, Successor: request.Successor, PolicyDigest: request.PolicyDigest},
		MaxEnvelopeBytes: strconv.FormatInt(maxEnvelope, 10)}
	mac, err := relayHostMAC(secret, append([]string{relayV2BudgetBrokerResponseDomain}, relayV2BudgetBrokerFields(response)...)...)
	if err != nil {
		return err
	}
	response.MAC = hex.EncodeToString(mac)
	encoded, err := json.Marshal(response)
	if err != nil || len(encoded)+1 > relayV2BudgetFrameLimit {
		return errRelayServerAuthorityMismatch
	}
	_, err = io.Copy(output, bytes.NewReader(append(encoded, '\n')))
	return err
}

func verifyStoppedRelayV2BrokerSQL(ctx context.Context, db *sql.DB, authority relayAuthorityDatabase,
	head relayHostAuthorityHead, first relaypolicy.FirstContactBrokerBudget) error {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, err := authority.current(ctx, tx)
	if err != nil || current != head {
		return errRelayServerAuthorityMismatch
	}
	pinned, err := relaypolicy.InspectFirstContactBrokerBudget(ctx, tx, authority.scope, first)
	if err != nil || !pinned {
		return errRelayServerAuthorityMismatch
	}
	if err := tx.Commit(); err != nil || ctx.Err() != nil {
		return errRelayServerAuthorityMismatch
	}
	return nil
}
