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
	"math"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayV2BrokerVerifyRequestDomain = "pawtalk-relay-v2-broker-verify-request-v1"
const relayV2BrokerVerifyResponseDomain = "pawtalk-relay-v2-broker-verify-response-v1"
const relayF7LeaseMarkerBrokerVerifyRequestDomain = "pawtalk-relay-f7-lease-marker-broker-verify-request-v1"
const relayF7LeaseMarkerBrokerVerifyResponseDomain = "pawtalk-relay-f7-lease-marker-broker-verify-response-v1"

type relayV2BrokerVerifyFrame struct {
	Version                int                    `json:"version"`
	Binding                relayHostBinding       `json:"binding"`
	Head                   relayHostAuthorityHead `json:"head"`
	Nonce                  string                 `json:"nonce"`
	Key                    string                 `json:"key"`
	Policy                 json.RawMessage        `json:"policy"`
	PolicyDigest           string                 `json:"policyDigest"`
	MaxEnvelopeBytes       string                 `json:"maxEnvelopeBytes"`
	ExpectedPhysicalDigest string                 `json:"expectedPhysicalDigest"`
	MAC                    string                 `json:"mac"`
}

func (request relayV2BrokerVerifyFrame) fields() []string {
	return []string{request.Binding.Project, request.Binding.RelayID, request.Binding.Generation,
		request.Binding.RuntimeID, strconv.FormatInt(request.Head.Revision, 10),
		request.Head.Operation, request.Head.Digest, request.Nonce, request.PolicyDigest,
		request.MaxEnvelopeBytes, request.ExpectedPhysicalDigest}
}

type relayV2BrokerVerifyResponse struct {
	Version          int                    `json:"version"`
	Binding          relayHostBinding       `json:"binding"`
	Head             relayHostAuthorityHead `json:"head"`
	Nonce            string                 `json:"nonce"`
	PolicyDigest     string                 `json:"policyDigest"`
	MaxEnvelopeBytes string                 `json:"maxEnvelopeBytes"`
	PhysicalDigest   string                 `json:"physicalDigest"`
	ManifestDigest   string                 `json:"manifestDigest"`
	BrokerReady      bool                   `json:"brokerReady"`
	MAC              string                 `json:"mac"`
}

func runStandaloneRelayV2BrokerVerifyWorkerWithPayload(open relayV2BudgetOpenPayload) error {
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelayV2BrokerVerifyWorkerWithPayload(ctx, stateDir(), os.Stdin, os.Stdout, open)
}

func runStandaloneRelayF7LeaseMarkerBrokerVerifyWorkerWithPayload(open relayV2BudgetOpenPayload) error {
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelayBrokerVerifyWorkerWithPayload(ctx, stateDir(), os.Stdin, os.Stdout, open, 8,
		relayF7LeaseMarkerBrokerVerifyRequestDomain, relayF7LeaseMarkerBrokerVerifyResponseDomain)
}

func runRelayV2BrokerVerifyWorkerWithPayload(ctx context.Context, dataDir string, input io.Reader,
	output io.Writer, open relayV2BudgetOpenPayload) error {
	return runRelayBrokerVerifyWorkerWithPayload(ctx, dataDir, input, output, open, 7,
		relayV2BrokerVerifyRequestDomain, relayV2BrokerVerifyResponseDomain)
}

func runRelayBrokerVerifyWorkerWithPayload(ctx context.Context, dataDir string, input io.Reader,
	output io.Writer, open relayV2BudgetOpenPayload, protocol int, requestDomain, responseDomain string) error {
	if open == nil ||
		(protocol != 7 || requestDomain != relayV2BrokerVerifyRequestDomain ||
			responseDomain != relayV2BrokerVerifyResponseDomain) &&
			(protocol != 8 || requestDomain != relayF7LeaseMarkerBrokerVerifyRequestDomain ||
				responseDomain != relayF7LeaseMarkerBrokerVerifyResponseDomain) {
		return errRelayV2BrokerStatus
	}
	reader := bufio.NewReaderSize(input, relayV2BudgetFrameLimit+1)
	line, err := reader.ReadSlice('\n')
	if err != nil || len(line) > relayV2BudgetFrameLimit || ctx.Err() != nil {
		return errRelayV2BrokerStatus
	}
	var extra [1]byte
	if n, err := reader.Read(extra[:]); n != 0 || err != io.EOF {
		return errRelayV2BrokerStatus
	}
	payload := bytes.TrimSuffix(line, []byte{'\n'})
	object, err := decodeRelayDenyPolicyObject(payload, "version", "binding", "head", "nonce", "key",
		"policy", "policyDigest", "maxEnvelopeBytes", "expectedPhysicalDigest", "mac")
	if err != nil {
		return errRelayV2BrokerStatus
	}
	if _, err := decodeRelayDenyPolicyObject(object["binding"], "project", "relayId", "generation", "runtimeId"); err != nil {
		return errRelayV2BrokerStatus
	}
	if _, err := decodeRelayDenyPolicyObject(object["head"], "revision", "operation", "digest"); err != nil {
		return errRelayV2BrokerStatus
	}
	var request relayV2BrokerVerifyFrame
	if json.Unmarshal(payload, &request) != nil || request.Version != 1 || !request.Binding.valid() ||
		!request.Head.valid() || !validHexID(request.Nonce, 64) || !validHexID(request.Key, 64) ||
		!validHexID(request.PolicyDigest, 64) || !validHexID(request.ExpectedPhysicalDigest, 64) ||
		!validHexID(request.MAC, 64) || len(request.Policy) == 0 {
		return errRelayV2BrokerStatus
	}
	maxEnvelope, err := relayV2Decimal(request.MaxEnvelopeBytes)
	if err != nil || maxEnvelope > relayBrokerEnvelopeCeiling {
		return errRelayV2BrokerStatus
	}
	var secret [32]byte
	decoded, _ := hex.DecodeString(request.Key)
	copy(secret[:], decoded)
	clear(decoded)
	defer clear(secret[:])
	if secret == [32]byte{} {
		return errRelayV2BrokerStatus
	}
	want, err := relayHostMAC(secret, append([]string{requestDomain}, request.fields()...)...)
	proof, proofErr := hex.DecodeString(request.MAC)
	if err != nil || proofErr != nil || !hmac.Equal(want, proof) {
		return errRelayV2BrokerStatus
	}
	scope := relaypolicy.FriendCodeScope{RelayID: request.Binding.RelayID, GenerationID: request.Binding.Generation}
	approved, err := parseRelayV2BudgetPolicy(request.Policy, request.PolicyDigest, scope)
	if err != nil || approved.NextV1 != approved.PreviousV1 ||
		approved.TotalStoreBytes <= 0 || approved.TotalStoreBytes > (math.MaxInt64-(64<<20))/4 {
		return errRelayV2BrokerStatus
	}
	physicalDigest, err := relayV2PhysicalConfigDigest(request.PolicyDigest, maxEnvelope)
	if err != nil || physicalDigest != request.ExpectedPhysicalDigest {
		return errRelayV2BrokerStatus
	}
	path := filepath.Join(dataDir, membershipDatabaseFile)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return errRelayV2BrokerStatus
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
	first, err := verifyStoppedRelayBrokerVerifySQL(ctx, db, scope, request.Head, approved, protocol)
	if err != nil {
		return err
	}
	release()
	release = nil
	brokerDir, closeLease, err := open(dataDir, request.Binding)
	if err != nil {
		return err
	}
	defer closeLease()
	currentFile, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, currentFile) {
		return errRelayV2BrokerStatus
	}
	if _, err := verifyStoppedRelayBrokerVerifySQL(ctx, db, scope, request.Head, approved, protocol); err != nil {
		return err
	}
	maxSnapshot := approved.TotalStoreBytes*4 + (64 << 20)
	before, err := scanRelayV2BrokerSnapshot(ctx, brokerDir, maxSnapshot)
	if err != nil {
		return err
	}
	physicalDigest, err = verifyStoppedRelayV2BrokerPhysical(ctx, brokerDir, scope, approved, maxEnvelope, first)
	if err != nil || physicalDigest != request.ExpectedPhysicalDigest {
		return errRelayV2BrokerStatus
	}
	after, err := scanRelayV2BrokerSnapshot(ctx, brokerDir, maxSnapshot)
	if err != nil || !sameRelayV2BrokerSnapshotManifest(before, after) || !sameRelayV2BrokerSnapshotIdentity(before, after) {
		return errRelayV2BrokerStatus
	}
	if _, err := verifyStoppedRelayBrokerVerifySQL(ctx, db, scope, request.Head, approved, protocol); err != nil {
		return err
	}
	manifestDigest := relayV2BrokerSnapshotDigest(after)
	response := relayV2BrokerVerifyResponse{Version: 1, Binding: request.Binding, Head: request.Head,
		Nonce: request.Nonce, PolicyDigest: request.PolicyDigest, MaxEnvelopeBytes: request.MaxEnvelopeBytes,
		PhysicalDigest: physicalDigest, ManifestDigest: hex.EncodeToString(manifestDigest[:]), BrokerReady: true}
	fields := append(request.fields(), response.ManifestDigest, "1")
	responseMAC, err := relayHostMAC(secret, append([]string{responseDomain}, fields...)...)
	if err != nil {
		return err
	}
	response.MAC = hex.EncodeToString(responseMAC)
	encoded, err := json.Marshal(response)
	if err != nil || len(encoded)+1 > relayV2BudgetFrameLimit {
		return errRelayV2BrokerStatus
	}
	_, err = io.Copy(output, bytes.NewReader(append(encoded, '\n')))
	return err
}

func verifyStoppedRelayV2BrokerVerifySQL(ctx context.Context, db *sql.DB, scope relaypolicy.FriendCodeScope,
	head relayHostAuthorityHead, approved relaypolicy.DeviceMailboxBudgetSplitApproval) (relaypolicy.FirstContactBrokerBudget, error) {
	return verifyStoppedRelayBrokerVerifySQL(ctx, db, scope, head, approved, 7)
}

func verifyStoppedRelayBrokerVerifySQL(ctx context.Context, db *sql.DB, scope relaypolicy.FriendCodeScope,
	head relayHostAuthorityHead, approved relaypolicy.DeviceMailboxBudgetSplitApproval, protocol int) (relaypolicy.FirstContactBrokerBudget, error) {
	var first relaypolicy.FirstContactBrokerBudget
	var version int
	if db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version) != nil ||
		version != protectedDataSchemaVersion && version != protectedStandaloneSchemaVersion {
		return first, errRelayV2BrokerStatus
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return first, err
	}
	defer tx.Rollback()
	if protocol != 7 && protocol != 8 {
		return first, errRelayV2BrokerStatus
	}
	authority := relayAuthorityDatabase{db: db, scope: scope, protocol: protocol, maxRows: relayStartupMaxAuthorityRows}
	current, err := authority.current(ctx, tx)
	if err != nil || current != head {
		return first, errRelayV2BrokerStatus
	}
	pinned, err := relaypolicy.InspectDeviceMailboxBrokerBudget(ctx, tx, scope, approved.PreviousV1)
	if err != nil || !pinned {
		return first, errRelayV2BrokerStatus
	}
	pinned, err = relaypolicy.InspectDeviceMailboxBrokerBudgetV2(ctx, tx, scope, approved.V2, approved.DecisionDigest)
	if err != nil || !pinned {
		return first, errRelayV2BrokerStatus
	}
	if err := tx.QueryRowContext(ctx, `SELECT max_envelope_bytes,max_reserved_bytes,max_reservations,
		max_retained_reservations,resolutions FROM relay_first_contact_broker_budget
		WHERE relay_id=? AND generation_id=?`, scope.RelayID, scope.GenerationID).Scan(
		&first.MaxEnvelopeBytes, &first.MaxReservedBytes, &first.MaxReservations,
		&first.MaxRetainedReservations, &first.Resolutions); err != nil {
		return first, errRelayV2BrokerStatus
	}
	pinned, err = relaypolicy.InspectFirstContactBrokerBudget(ctx, tx, scope, first)
	if err != nil || !pinned {
		return first, errRelayV2BrokerStatus
	}
	_, firstBytes, err := first.Capacity(approved.PreviousV1.PayloadOverheadBytes, approved.PreviousV1.MarkerBytes)
	if err != nil || firstBytes != approved.FirstContactBytes {
		return first, errRelayV2BrokerStatus
	}
	if err := tx.Commit(); err != nil || ctx.Err() != nil {
		return first, errRelayV2BrokerStatus
	}
	return first, nil
}
