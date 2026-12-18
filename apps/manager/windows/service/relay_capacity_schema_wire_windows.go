//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"
)

// The pinned native Community pipe exposes this lane only after a protected
// runtime rebound. An operator workflow must first qualify the exact process,
// F and Community-only restart. No result opens DM.
var errWindowsRelayCapacitySchemaWire = errors.New("Windows Relay capacity schema exchange is unavailable")

const windowsRelaySchemaChallengeDomain = "pawtalk/relay-capacity/schema-challenge-response/v1"
const windowsRelaySchemaRequestDomain = "pawtalk/relay-capacity/schema-request/v1"
const windowsRelaySchemaResponseDomain = "pawtalk/relay-capacity/control-response/v1"
const windowsRelaySchemaChallengeLifetime = 3 * time.Second
const windowsRelaySchemaZeroDigest = "0000000000000000000000000000000000000000000000000000000000000000"

type windowsRelaySchemaObservation struct {
	state, revision, operation, digest string
}

func windowsRelaySchemaObservationFromRaw(raw []byte) (windowsRelaySchemaObservation, bool) {
	fields, err := windowsRelayPlanJSONObject(raw)
	version := string(fields["wireVersion"])
	if err != nil || (version != `"2"` && version != `"3"`) ||
		(version == `"2"` && len(fields) != 5) ||
		(version == `"3"` && (len(fields) != 6 || !validWindowsRelayCapacityBrokerBudgets(fields["brokerBudgets"]))) ||
		!bytes.Equal(fields["s"], []byte("null")) || !bytes.Equal(fields["c"], []byte("null")) {
		return windowsRelaySchemaObservation{}, false
	}
	var state string
	if !windowsRelayPlanString(fields["schema"], &state) || (state != "ABSENT" && state != "EMPTY") {
		return windowsRelaySchemaObservation{}, false
	}
	f, err := windowsRelayPlanJSONObject(fields["f"])
	if err != nil || len(f) != 3 {
		return windowsRelaySchemaObservation{}, false
	}
	var head struct {
		Revision, Operation, Digest string
	}
	if json.Unmarshal(fields["f"], &head) != nil || !validWindowsRelayCapacityDecimal(head.Revision) ||
		!windowsRelayLaunchHex(head.Operation, 64) || !windowsRelayLaunchHex(head.Digest, 64) {
		return windowsRelaySchemaObservation{}, false
	}
	return windowsRelaySchemaObservation{state, head.Revision, head.Operation, head.Digest}, true
}

type windowsRelaySchemaChallenge struct {
	Operation         string `json:"operation"`
	RuntimeInstanceID string `json:"runtimeInstanceID"`
	SessionNonce      string `json:"sessionNonce"`
	ObservationDigest string `json:"observationDigest"`
	State             string `json:"state"`
	FRevision         string `json:"fRevision"`
	FOperation        string `json:"fOperation"`
	FDigest           string `json:"fDigest"`
	IssuedAtMS        string `json:"issuedAtMS"`
	ExpiresAtMS       string `json:"expiresAtMS"`
	MAC               string `json:"mac"`
}

func windowsRelaySchemaChallengeFields(challenge windowsRelaySchemaChallenge) []string {
	return []string{challenge.RuntimeInstanceID, challenge.SessionNonce, challenge.ObservationDigest,
		challenge.State, challenge.FRevision, challenge.FOperation, challenge.FDigest,
		challenge.IssuedAtMS, challenge.ExpiresAtMS}
}

// A signed capacity-observe must precede each separate schema challenge.
// Call outside session.handle, which already owns session.mu; this helper
// owns the mutex itself. The challenge grants no schema write.
func (session *windowsRelayCommunityAuthoritySession) issueWindowsRelaySchemaChallenge(
	ctx context.Context, request []byte, live func() bool) ([]byte, error) {
	if session == nil || ctx == nil || ctx.Err() != nil || live == nil || !live() ||
		!bytes.Equal(request, []byte(`{"operation":"schema-challenge"}`)) {
		return nil, errWindowsRelayCapacitySchemaWire
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	age := time.Since(session.capacityIssued)
	if !session.issued || session.genesis != "" || session.secret == [32]byte{} ||
		session.schemaInFlight || len(session.capacityObserved) == 0 || age < 0 || age > 5*time.Second {
		return nil, errWindowsRelayCapacitySchemaWire
	}
	observed, valid := windowsRelaySchemaObservationFromRaw(session.capacityObserved)
	if !valid {
		return nil, errWindowsRelayCapacitySchemaWire
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == [32]byte{} {
		return nil, errWindowsRelayCapacitySchemaWire
	}
	issued := time.Now()
	digest := sha256.Sum256(session.capacityObserved)
	challenge := windowsRelaySchemaChallenge{Operation: "schema-challenge",
		RuntimeInstanceID: session.runtimeID, SessionNonce: hex.EncodeToString(nonce[:]),
		ObservationDigest: hex.EncodeToString(digest[:]), State: observed.state,
		FRevision: observed.revision, FOperation: observed.operation, FDigest: observed.digest,
		IssuedAtMS:  strconv.FormatInt(issued.UnixMilli(), 10),
		ExpiresAtMS: strconv.FormatInt(issued.Add(windowsRelaySchemaChallengeLifetime).UnixMilli(), 10)}
	mac, err := windowsRelayHostFrameMAC(session.secret, windowsRelaySchemaChallengeDomain,
		windowsRelaySchemaChallengeFields(challenge))
	if err != nil || !live() || ctx.Err() != nil {
		return nil, errWindowsRelayCapacitySchemaWire
	}
	challenge.MAC = hex.EncodeToString(mac)
	session.schemaNonce, session.schemaDigest, session.schemaIssued = challenge.SessionNonce, challenge.ObservationDigest, issued
	return json.Marshal(challenge)
}

type windowsRelaySchemaRequest struct {
	WireVersion       string `json:"wireVersion"`
	Kind              string `json:"kind"`
	RuntimeInstanceID string `json:"runtimeInstanceID"`
	SessionNonce      string `json:"sessionNonce"`
	RequestNonce      string `json:"requestNonce"`
	OperationID       string `json:"operationID"`
	State             string `json:"state"`
	FRevision         string `json:"fRevision"`
	FOperation        string `json:"fOperation"`
	FDigest           string `json:"fDigest"`
	DDLDigest         string `json:"ddlDigest"`
	PreparedDigest    string `json:"preparedDigest"`
	ObservationDigest string `json:"observationDigest"`
	MAC               string `json:"mac"`
}

func windowsRelaySchemaRequestFields(request windowsRelaySchemaRequest) []string {
	return []string{request.WireVersion, request.Kind, request.RuntimeInstanceID, request.SessionNonce,
		request.RequestNonce, request.OperationID, request.State, request.FRevision, request.FOperation,
		request.FDigest, request.DDLDigest, request.PreparedDigest, request.ObservationDigest}
}

type windowsRelaySchemaClaim struct {
	request        windowsRelaySchemaRequest
	binding        windowsRelayWorkerBinding
	observationRaw []byte
	valid          bool
}

// Parse and consume the one-use challenge while holding only session.mu.
// Call outside session.handle. The caller must finish this helper before
// taking operation.lock or reading native F.
func (session *windowsRelayCommunityAuthoritySession) consumeWindowsRelaySchemaRequest(
	ctx context.Context, raw []byte, live func() bool) (windowsRelaySchemaClaim, error) {
	denied := windowsRelaySchemaClaim{}
	if session == nil || ctx == nil || ctx.Err() != nil || live == nil || !live() ||
		len(raw) == 0 || len(raw) > windowsRelayFrameLimit || rejectDuplicateJSON(raw) != nil {
		return denied, errWindowsRelayCapacitySchemaWire
	}
	fields, err := windowsRelayPlanJSONObject(raw)
	if err != nil || len(fields) != 14 {
		return denied, errWindowsRelayCapacitySchemaWire
	}
	var request windowsRelaySchemaRequest
	if json.Unmarshal(raw, &request) != nil {
		return denied, errWindowsRelayCapacitySchemaWire
	}
	canonical, _ := json.Marshal(request)
	if !bytes.Equal(canonical, raw) {
		return denied, errWindowsRelayCapacitySchemaWire
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	if !session.issued || session.secret == [32]byte{} || session.schemaInFlight ||
		session.schemaNonce == "" || request.SessionNonce != session.schemaNonce ||
		request.RuntimeInstanceID != session.runtimeID {
		return denied, errWindowsRelayCapacitySchemaWire
	}
	// Consume before payload/MAC validation. A malformed claim cannot use the
	// same nonce for a second candidate; only a new observation can proceed.
	session.schemaNonce = ""
	session.schemaInFlight = true
	age := time.Since(session.schemaIssued)
	digest := sha256.Sum256(session.capacityObserved)
	observed, valid := windowsRelaySchemaObservationFromRaw(session.capacityObserved)
	if age < 0 || age >= windowsRelaySchemaChallengeLifetime || !valid ||
		request.WireVersion != "1" || !windowsRelayLaunchHex(request.RequestNonce, 64) ||
		!windowsRelayLaunchHex(request.OperationID, 64) || !windowsRelayLaunchHex(request.MAC, 64) ||
		request.DDLDigest != windowsRelayCapacitySchemaDDL ||
		request.ObservationDigest != session.schemaDigest ||
		request.ObservationDigest != hex.EncodeToString(digest[:]) ||
		request.State != observed.state || request.FRevision != observed.revision ||
		request.FOperation != observed.operation || request.FDigest != observed.digest ||
		!live() || ctx.Err() != nil {
		return denied, errWindowsRelayCapacitySchemaWire
	}
	if request.Kind == "SCHEMA_PREPARE" {
		if request.State != "ABSENT" || request.PreparedDigest != windowsRelaySchemaZeroDigest {
			return denied, errWindowsRelayCapacitySchemaWire
		}
	} else if request.Kind == "SCHEMA_CONFIRM" {
		if request.State != "EMPTY" || !windowsRelayLaunchHex(request.PreparedDigest, 64) ||
			request.PreparedDigest == windowsRelaySchemaZeroDigest {
			return denied, errWindowsRelayCapacitySchemaWire
		}
	} else {
		return denied, errWindowsRelayCapacitySchemaWire
	}
	provided, err := hex.DecodeString(request.MAC)
	expected, macErr := windowsRelayHostFrameMAC(session.secret, windowsRelaySchemaRequestDomain,
		windowsRelaySchemaRequestFields(request))
	if err != nil || macErr != nil || !hmac.Equal(provided, expected) {
		return denied, errWindowsRelayCapacitySchemaWire
	}
	return windowsRelaySchemaClaim{request: request, binding: session.binding,
		observationRaw: bytes.Clone(session.capacityObserved), valid: true}, nil
}

// The caller holds operation.lock and supplies independently checked current
// native F plus the exact pinned SQL snapshot from the claim. These predicates
// must not perform Server IPC under the Host lock. The journal itself spends
// virginity before PREPARED and accepts only exact PREPARED→CONFIRMED.
func applyWindowsRelaySchemaClaim(journal *windowsRelayCapacitySchemaJournal,
	lease *windowsRelayHostOperationLease, claim windowsRelaySchemaClaim,
	verifiedCurrentF, verifiedSchemaState func(windowsRelayCapacitySchemaRecord) bool) (windowsRelayCapacitySchemaRecord, error) {
	if journal == nil || lease == nil || !claim.valid || verifiedCurrentF == nil || verifiedSchemaState == nil {
		return windowsRelayCapacitySchemaRecord{}, errWindowsRelayCapacitySchemaWire
	}
	request := claim.request
	if claim.binding.Project != journal.identity.record.Project || claim.binding.RelayID == "" ||
		claim.binding.Generation == "" || request.DDLDigest != windowsRelayCapacitySchemaDDL {
		return windowsRelayCapacitySchemaRecord{}, errWindowsRelayCapacitySchemaWire
	}
	if request.Kind == "SCHEMA_PREPARE" {
		record := windowsRelayCapacitySchemaRecord{RelayID: claim.binding.RelayID,
			Generation: claim.binding.Generation, Operation: request.OperationID,
			Runtime: request.RuntimeInstanceID, Session: request.SessionNonce,
			FRevision: request.FRevision, FOperation: request.FOperation, FDigest: request.FDigest}
		if err := journal.prepare(lease, record, verifiedCurrentF, verifiedSchemaState); err != nil {
			return windowsRelayCapacitySchemaRecord{}, errWindowsRelayCapacitySchemaWire
		}
		phase, prepared, err := journal.read()
		if err != nil || phase != "SCHEMA_PREPARED" || prepared == nil {
			return windowsRelayCapacitySchemaRecord{}, errWindowsRelayCapacitySchemaWire
		}
		return *prepared, nil
	}
	if request.Kind != "SCHEMA_CONFIRM" {
		return windowsRelayCapacitySchemaRecord{}, errWindowsRelayCapacitySchemaWire
	}
	phase, prepared, err := journal.read()
	if err != nil || phase != "SCHEMA_PREPARED" || prepared == nil ||
		prepared.RecordDigest != request.PreparedDigest || prepared.Operation != request.OperationID ||
		prepared.Runtime != request.RuntimeInstanceID || prepared.FRevision != request.FRevision ||
		prepared.FOperation != request.FOperation || prepared.FDigest != request.FDigest ||
		prepared.RelayID != claim.binding.RelayID || prepared.Generation != claim.binding.Generation {
		return windowsRelayCapacitySchemaRecord{}, errWindowsRelayCapacitySchemaWire
	}
	// Confirmation uses a distinct challenge nonce after a fresh EMPTY read;
	// the journal's session nonce remains the PREPARE nonce by design.
	if err := journal.confirm(lease, *prepared, verifiedCurrentF, verifiedSchemaState); err != nil {
		return windowsRelayCapacitySchemaRecord{}, errWindowsRelayCapacitySchemaWire
	}
	phase, confirmed, err := journal.read()
	if err != nil || phase != "SCHEMA_CONFIRMED" || confirmed == nil {
		return windowsRelayCapacitySchemaRecord{}, errWindowsRelayCapacitySchemaWire
	}
	return *confirmed, nil
}

type windowsRelaySchemaResponse struct {
	windowsRelaySchemaRequest
	RecordDigest string `json:"recordDigest"`
}

func windowsRelaySchemaResponseFields(response windowsRelaySchemaResponse) []string {
	return append(windowsRelaySchemaRequestFields(response.windowsRelaySchemaRequest), response.RecordDigest)
}

// Called outside session.handle and only after the Host lock is released. If the process or challenge
// changed after durable journal write, no response is sent and recovery is
// intentionally closed rather than minting another permit.
func (session *windowsRelayCommunityAuthoritySession) signWindowsRelaySchemaResult(
	ctx context.Context, claim windowsRelaySchemaClaim, record windowsRelayCapacitySchemaRecord,
	live func() bool) ([]byte, error) {
	if session == nil || ctx == nil || ctx.Err() != nil || live == nil || !live() || !claim.valid {
		return nil, errWindowsRelayCapacitySchemaWire
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	request := claim.request
	phase := "SCHEMA_PREPARED"
	if request.Kind == "SCHEMA_CONFIRM" {
		phase = "SCHEMA_CONFIRMED"
	}
	if !session.schemaInFlight || session.secret == [32]byte{} ||
		request.RuntimeInstanceID != session.runtimeID || request.ObservationDigest != session.schemaDigest ||
		claim.binding != session.binding || time.Since(session.schemaIssued) >= windowsRelaySchemaChallengeLifetime ||
		record.Phase != phase || record.Operation != request.OperationID ||
		record.Runtime != request.RuntimeInstanceID || record.FRevision != request.FRevision ||
		record.FOperation != request.FOperation || record.FDigest != request.FDigest ||
		(request.Kind == "SCHEMA_PREPARE" && record.Session != request.SessionNonce) ||
		record.DDLDigest != request.DDLDigest || !windowsRelayLaunchHex(record.RecordDigest, 64) ||
		!live() {
		return nil, errWindowsRelayCapacitySchemaWire
	}
	response := windowsRelaySchemaResponse{windowsRelaySchemaRequest: request, RecordDigest: record.RecordDigest}
	response.Kind = phase
	response.MAC = ""
	mac, err := windowsRelayHostFrameMAC(session.secret, windowsRelaySchemaResponseDomain,
		windowsRelaySchemaResponseFields(response))
	if err != nil || ctx.Err() != nil || !live() {
		return nil, errWindowsRelayCapacitySchemaWire
	}
	response.MAC = hex.EncodeToString(mac)
	session.schemaInFlight = false
	session.schemaDigest = ""
	clear(session.capacityObserved)
	session.capacityObserved = nil
	return json.Marshal(response)
}
