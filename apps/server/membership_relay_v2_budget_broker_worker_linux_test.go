//go:build linux

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayV2BudgetStoppedBrokerWorkerPreservesV1AndExactRetry(t *testing.T) {
	ctx := t.Context()
	room := t.TempDir()
	if exported := os.Getenv("PAWTALK_TEST_F7_EXPORT_DIR"); exported != "" {
		if !filepath.IsAbs(exported) {
			t.Fatal("F7 fixture export must be absolute")
		}
		if err := os.Mkdir(exported, 0700); err != nil {
			t.Fatal(err)
		}
		room = exported
	}
	store, err := openMembershipStore(filepath.Join(room, membershipDatabaseFile))
	if err != nil {
		t.Fatal(err)
	}
	binding := relayHostBinding{Project: "pawtalk-000000000001", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
	scopeV1, v1 := testEmbeddedRelayBrokerConfig(t, "b")
	if scopeV1 != scope {
		t.Fatal("test scope changed")
	}
	v2 := v1
	v2.StreamID, err = relaypolicy.DeviceMailboxBrokerStreamV2ID(scope)
	if err != nil {
		t.Fatal(err)
	}
	v2.MaxRecords, v2.MaxBytes = 4, 64<<10
	first := relaypolicy.FirstContactBrokerBudget{MaxEnvelopeBytes: 32, MaxReservedBytes: 32, MaxReservations: 1}
	_, firstBytes, err := first.Capacity(v1.PayloadOverheadBytes, v1.MarkerBytes)
	if err != nil {
		t.Fatal(err)
	}
	approved := relaypolicy.DeviceMailboxBudgetSplitApproval{PreviousV1: v1, NextV1: v1, V2: v2,
		MailboxBytes: v1.MaxBytes + v2.MaxBytes, QueueMaxReservations: 6,
		QueueMaxRetainedReservations: 6, QueueMaxReservedBytes: 4096,
		FirstContactBytes: firstBytes, TotalStoreBytes: v1.MaxBytes + v2.MaxBytes + firstBytes}
	approved.DecisionDigest, err = relaypolicy.DeviceMailboxBudgetSplitDigest(scope, approved)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.EnsureSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	for _, upgrade := range []func(context.Context, *sql.Tx) error{
		ensureRelayPreacceptGenesisSchema, ensureRelayDecisionHeadGenesisSchema, ensureRelaySuccessorPreKeyGenesisSchema,
	} {
		if err := upgrade(ctx, tx); err != nil {
			t.Fatal(err)
		}
	}
	if err := relaypolicy.ProvisionDeviceMailboxBrokerBudget(ctx, tx, scope, v1); err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.ProvisionFirstContactBrokerBudget(ctx, tx, scope, first); err != nil {
		t.Fatal(err)
	}
	authority := relayAuthorityDatabase{db: store.db, scope: scope, protocol: 6, maxRows: 1024}
	priorDigest, err := authority.authorityDigestForProtocol(ctx, tx, 6)
	if err != nil {
		t.Fatal(err)
	}
	prior := relayHostAuthorityHead{Revision: 1, Operation: strings.Repeat("d", 64), Digest: priorDigest}
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_server_authority
		(id,relay_id,generation_id,revision,operation,digest) VALUES(1,?,?,?,?,?)`,
		scope.RelayID, scope.GenerationID, prior.Revision, prior.Operation, prior.Digest); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	lease, err := openLinuxStandaloneRelayPayload(room, scope)
	if err != nil {
		t.Fatal(err)
	}
	broker, err := openEmbeddedRelayBrokerForOwner(ctx, lease.brokerDir, scope, v1, 4096, &first, true)
	if err != nil {
		t.Fatal(err)
	}
	key := relayJetStreamTestKey("F7 Linux worker old ciphertext")
	expires := time.Now().Add(time.Hour).Truncate(time.Millisecond)
	if err := broker.PutIfAbsent(ctx, key, []byte("old ciphertext"), expires); err != nil {
		t.Fatal(err)
	}
	before, err := broker.Lookup(ctx, key)
	if err != nil || before == nil {
		t.Fatal(err)
	}
	broker.Close()
	lease.close()
	read, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	planned, err := authority.planRelayV2BudgetMigration(ctx, read, prior, strings.Repeat("e", 64), approved)
	_ = read.Rollback()
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.commitPreparedRelayV2BudgetMigration(ctx, prior, planned, approved); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `PRAGMA user_version=`+strconv.Itoa(protectedStandaloneSchemaVersion)); err != nil {
		t.Fatal(err)
	}
	if err := store.db.Close(); err != nil {
		t.Fatal(err)
	}
	budgetWire := func(b relaypolicy.DeviceMailboxBrokerBudget) relayV2BudgetWire {
		return relayV2BudgetWire{StreamID: b.StreamID, MaxRecords: strconv.FormatInt(b.MaxRecords, 10),
			MaxBytes: strconv.FormatInt(b.MaxBytes, 10), PayloadOverheadBytes: strconv.FormatInt(b.PayloadOverheadBytes, 10),
			MarkerBytes: strconv.FormatInt(b.MarkerBytes, 10)}
	}
	policy, err := json.Marshal(relayV2PolicyWire{PreviousV1: budgetWire(v1), NextV1: budgetWire(v1), V2: budgetWire(v2),
		MailboxBytes: strconv.FormatInt(approved.MailboxBytes, 10), QueueMaxReservations: "6",
		QueueMaxRetainedReservations: "6", QueueMaxReservedBytes: "4096",
		FirstContactBytes: strconv.FormatInt(firstBytes, 10), TotalStoreBytes: strconv.FormatInt(approved.TotalStoreBytes, 10),
		AuthorityEvidenceBytes: "0"})
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("PAWTALK_TEST_F7_EXPORT_DIR") != "" {
		fixture, err := json.Marshal(struct {
			Binding          relayHostBinding       `json:"binding"`
			Head             relayHostAuthorityHead `json:"head"`
			Successor        relayHostAuthorityHead `json:"successor"`
			Policy           json.RawMessage        `json:"policy"`
			PolicyDigest     string                 `json:"policyDigest"`
			MaxEnvelopeBytes string                 `json:"maxEnvelopeBytes"`
		}{binding, prior, planned, policy, approved.DecisionDigest, "4096"})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(room, "f7-broker-fixture.json"), fixture, 0600); err != nil {
			t.Fatal(err)
		}
		t.Skip("synthetic stopped F7 fixture exported for external Manager-to-Server qualification")
	}
	var secret [32]byte
	secret[0] = 9
	frame := relayV2BudgetBrokerFrame{relayPreacceptPlanFrame: relayPreacceptPlanFrame{
		Version: 1, Binding: binding, Head: prior, Operation: planned.Operation,
		Nonce: strings.Repeat("f", 64), Key: hex.EncodeToString(secret[:]), Successor: &planned,
		Policy: policy, PolicyDigest: approved.DecisionDigest}, MaxEnvelopeBytes: "4096"}
	call := func() ([]byte, error) {
		mac, err := relayHostMAC(secret, append([]string{relayV2BudgetBrokerRequestDomain}, relayV2BudgetBrokerFields(frame)...)...)
		if err != nil {
			t.Fatal(err)
		}
		frame.MAC = hex.EncodeToString(mac)
		wire, err := json.Marshal(frame)
		if err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		err = runRelayV2BudgetBrokerWorker(ctx, room, bytes.NewReader(append(wire, '\n')), &output)
		return output.Bytes(), err
	}
	frame.MaxEnvelopeBytes = "4097"
	if receipt, err := call(); err == nil || len(receipt) != 0 {
		t.Fatal("wrong physical stream accepted")
	}
	frame.MaxEnvelopeBytes = "4096"
	firstReceipt, err := call()
	if err != nil {
		t.Fatal(err)
	}
	secondReceipt, err := call()
	if err != nil || !bytes.Equal(firstReceipt, secondReceipt) {
		t.Fatalf("F7 broker retry: %v", err)
	}
	var response relayV2BudgetBrokerFrame
	if json.Unmarshal(firstReceipt, &response) != nil || response.Successor == nil ||
		*response.Successor != planned || response.PolicyDigest != approved.DecisionDigest ||
		len(response.Policy) != 0 || response.Key != "" {
		t.Fatalf("bad broker receipt: %s", firstReceipt)
	}
	want, err := relayHostMAC(secret, append([]string{relayV2BudgetBrokerResponseDomain}, relayV2BudgetBrokerFields(response)...)...)
	proof, _ := hex.DecodeString(response.MAC)
	if err != nil || !bytes.Equal(want, proof) {
		t.Fatal("broker receipt MAC changed")
	}
	physicalDigest, err := relayV2PhysicalConfigDigest(approved.DecisionDigest, 4096)
	if err != nil {
		t.Fatal(err)
	}
	verify := relayV2BrokerVerifyFrame{Version: 1, Binding: binding, Head: planned,
		Nonce: strings.Repeat("1", 64), Key: hex.EncodeToString(secret[:]), Policy: policy,
		PolicyDigest: approved.DecisionDigest, MaxEnvelopeBytes: "4096", ExpectedPhysicalDigest: physicalDigest}
	verifyCall := func() ([]byte, error) {
		mac, err := relayHostMAC(secret, append([]string{relayV2BrokerVerifyRequestDomain}, verify.fields()...)...)
		if err != nil {
			t.Fatal(err)
		}
		verify.MAC = hex.EncodeToString(mac)
		wire, err := json.Marshal(verify)
		if err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		err = runRelayV2BrokerVerifyWorkerWithPayload(ctx, room, bytes.NewReader(append(wire, '\n')), &output,
			openStoppedRelayV2BrokerPayload)
		return output.Bytes(), err
	}
	verify.ExpectedPhysicalDigest = strings.Repeat("0", 64)
	if receipt, err := verifyCall(); err == nil || len(receipt) != 0 {
		t.Fatal("wrong Host physical checkpoint accepted")
	}
	verify.ExpectedPhysicalDigest = physicalDigest
	verify.Head.Digest = strings.Repeat("0", 64)
	if receipt, err := verifyCall(); err == nil || len(receipt) != 0 {
		t.Fatal("wrong CLEAN7 head accepted")
	}
	verify.Head = planned
	readOnly, err := openMembershipReadOnly(filepath.Join(room, membershipDatabaseFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyStoppedRelayV2BrokerVerifySQL(ctx, readOnly, scope, planned, approved); err != nil {
		t.Fatalf("F7 SQL physical verifier: %v", err)
	}
	readOnly.Close()
	physicalLease, err := openLinuxStandaloneRelayPayload(room, scope)
	if err != nil {
		t.Fatal(err)
	}
	observedPhysical, physicalErr := verifyStoppedRelayV2BrokerPhysical(ctx, physicalLease.brokerDir,
		scope, approved, 4096, first)
	physicalLease.close()
	if physicalErr != nil || observedPhysical != physicalDigest {
		t.Fatalf("F7 physical snapshot verifier: %s %v", observedPhysical, physicalErr)
	}
	verifiedReceipt, err := verifyCall()
	if err != nil {
		t.Fatalf("stopped physical verify: %v", err)
	}
	var verified relayV2BrokerVerifyResponse
	if json.Unmarshal(verifiedReceipt, &verified) != nil || !verified.BrokerReady ||
		verified.PhysicalDigest != physicalDigest || !validHexID(verified.ManifestDigest, 64) ||
		verified.Head != planned || verified.Binding != binding {
		t.Fatal("invalid physical verify receipt")
	}
	verifyMACFields := append(verify.fields(), verified.ManifestDigest, "1")
	want, err = relayHostMAC(secret, append([]string{relayV2BrokerVerifyResponseDomain}, verifyMACFields...)...)
	proof, _ = hex.DecodeString(verified.MAC)
	if err != nil || !bytes.Equal(want, proof) {
		t.Fatal("physical verify receipt MAC changed")
	}
	lease, err = openLinuxStandaloneRelayPayload(room, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.close()
	broker, err = openEmbeddedRelayBrokerForOwnerV2(ctx, lease.brokerDir, scope, v1, v2, 4096, &first, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	if after, err := broker.Lookup(ctx, key); err != nil || after == nil || *after != *before {
		t.Fatalf("old ciphertext after F7 worker: %+v, %v", after, err)
	}
}

func TestRelayV2BudgetExternalManagerFrame(t *testing.T) {
	requestPath, room := os.Getenv("PAWTALK_TEST_F7_EXTERNAL_FRAME"), os.Getenv("PAWTALK_TEST_F7_EXTERNAL_ROOM")
	if requestPath == "" || room == "" {
		t.Skip("no external Manager frame")
	}
	input, err := os.ReadFile(requestPath)
	if err != nil {
		t.Fatal(err)
	}
	var frame relayV2BudgetBrokerFrame
	if err := json.Unmarshal(input, &frame); err != nil {
		t.Fatal(err)
	}
	key, err := hex.DecodeString(frame.Key)
	if err != nil || len(key) != 32 {
		t.Fatal("invalid external key")
	}
	var secret [32]byte
	copy(secret[:], key)
	want, err := relayHostMAC(secret, append([]string{relayV2BudgetBrokerRequestDomain}, relayV2BudgetBrokerFields(frame)...)...)
	if err != nil || frame.MAC != hex.EncodeToString(want) {
		t.Fatalf("external Manager MAC mismatch: want %x, got %s", want, frame.MAC)
	}
	scope := relaypolicy.FriendCodeScope{RelayID: frame.Binding.RelayID, GenerationID: frame.Binding.Generation}
	if _, err := parseRelayV2BudgetPolicy(frame.Policy, frame.PolicyDigest, scope); err != nil {
		t.Fatalf("external policy: %v", err)
	}
	var output bytes.Buffer
	if err := runRelayV2BudgetBrokerWorker(t.Context(), room, bytes.NewReader(input), &output); err != nil {
		t.Fatalf("external Manager broker worker: %v", err)
	}
	var response relayV2BudgetBrokerFrame
	if err := json.Unmarshal(output.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	proof, _ := hex.DecodeString(response.MAC)
	want, err = relayHostMAC(secret, append([]string{relayV2BudgetBrokerResponseDomain}, relayV2BudgetBrokerFields(response)...)...)
	if err != nil || !bytes.Equal(want, proof) {
		t.Fatal("external Manager receipt MAC mismatch")
	}
}

func TestRelayV2BudgetExternalManagerBrokerState(t *testing.T) {
	room := os.Getenv("PAWTALK_TEST_F7_INSPECT_ROOM")
	if room == "" {
		t.Skip("no external Manager broker fixture")
	}
	raw, err := os.ReadFile(filepath.Join(room, "f7-broker-fixture.json"))
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Binding          relayHostBinding `json:"binding"`
		Policy           json.RawMessage  `json:"policy"`
		PolicyDigest     string           `json:"policyDigest"`
		MaxEnvelopeBytes string           `json:"maxEnvelopeBytes"`
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	scope := relaypolicy.FriendCodeScope{RelayID: spec.Binding.RelayID, GenerationID: spec.Binding.Generation}
	approved, err := parseRelayV2BudgetPolicy(spec.Policy, spec.PolicyDigest, scope)
	if err != nil {
		t.Fatal(err)
	}
	maxEnvelope, err := relayV2Decimal(spec.MaxEnvelopeBytes)
	if err != nil {
		t.Fatal(err)
	}
	first := relaypolicy.FirstContactBrokerBudget{MaxEnvelopeBytes: 32, MaxReservedBytes: 32, MaxReservations: 1}
	lease, err := openLinuxStandaloneRelayPayload(room, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.close()
	broker, err := openEmbeddedRelayBrokerForOwnerV2(t.Context(), lease.brokerDir, scope,
		approved.PreviousV1, approved.V2, maxEnvelope, &first, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	key := relayJetStreamTestKey("F7 Linux worker old ciphertext")
	old, err := broker.Get(t.Context(), key, 1, int64(len("old ciphertext")))
	if err != nil || old == nil || !bytes.Equal(old.Ciphertext, []byte("old ciphertext")) {
		t.Fatalf("old ciphertext after Python Manager joint gate: %+v, %v", old, err)
	}
	v1Info, err := broker.stream.Info(t.Context())
	if err != nil || v1Info.Config.MaxBytes != approved.PreviousV1.MaxBytes+approved.FirstContactBytes ||
		v1Info.Config.MaxMsgs != approved.PreviousV1.MaxRecords+1 {
		t.Fatalf("v1 physical stream changed: %+v, %v", v1Info, err)
	}
	v2Info, err := broker.streamV2.Info(t.Context())
	if err != nil || v2Info.Config.MaxBytes != approved.V2.MaxBytes ||
		v2Info.Config.MaxMsgs != approved.V2.MaxRecords || v2Info.State.Msgs != 0 || v2Info.State.LastSeq != 0 {
		t.Fatalf("v2 stream not empty and ready: %+v, %v", v2Info, err)
	}
}
