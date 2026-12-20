//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayWindowsSchemaChallengeDomain = "pawtalk/relay-capacity/schema-challenge-response/v1"
const relayWindowsSchemaRequestDomain = "pawtalk/relay-capacity/schema-request/v1"
const relayWindowsSchemaResponseDomain = "pawtalk/relay-capacity/control-response/v1"
const relayWindowsSchemaWaitDomain = "pawtalk/relay-capacity/wait-response/v1"

type relayWindowsSchemaChallenge struct {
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

type relayWindowsSchemaRequest struct {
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

type relayWindowsSchemaResponse struct {
	relayWindowsSchemaRequest
	RecordDigest string `json:"recordDigest"`
}

func relayWindowsSchemaMAC(secret [32]byte, domain string, fields ...string) string {
	mac := hmac.New(sha256.New, secret[:])
	for _, field := range append([]string{domain}, fields...) {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(field)))
		_, _ = mac.Write(size[:])
		_, _ = mac.Write([]byte(field))
	}
	return hex.EncodeToString(mac.Sum(nil))
}

func (challenge relayWindowsSchemaChallenge) fields() []string {
	return []string{challenge.RuntimeInstanceID, challenge.SessionNonce, challenge.ObservationDigest,
		challenge.State, challenge.FRevision, challenge.FOperation, challenge.FDigest,
		challenge.IssuedAtMS, challenge.ExpiresAtMS}
}

func (request relayWindowsSchemaRequest) fields() []string {
	return []string{request.WireVersion, request.Kind, request.RuntimeInstanceID, request.SessionNonce,
		request.RequestNonce, request.OperationID, request.State, request.FRevision, request.FOperation,
		request.FDigest, request.DDLDigest, request.PreparedDigest, request.ObservationDigest}
}

func (session *relayWindowsOrdinaryAuthoritySession) schemaHostSessionID() string {
	if session == nil {
		return ""
	}
	digest := sha256.Sum256(session.secret[:])
	return hex.EncodeToString(digest[:])
}

// waitCapacityAction distinguishes the signed native rebound from a signed
// legacy cutover request. Neither answer is itself a schema or F permit.
func (session *relayWindowsOrdinaryAuthoritySession) waitCapacityAction(ctx context.Context) (string,
	*relayWindowsCapacityCutoverSignal, error) {
	if session == nil || session.client == nil || session.secret == [32]byte{} || !session.binding.valid() {
		return "", nil, errRelayHostObservationDenied
	}
	raw, err := session.client.exchangeFrame(ctx, []byte(`{"operation":"capacity-wait"}`))
	if err != nil || len(raw) > relayWindowsFrameLimit {
		return "", nil, errRelayHostObservationDenied
	}
	return decodeRelayWindowsCapacityAction(raw, session.secret, session.client.discovery.runtimeID)
}

func decodeRelayWindowsCapacityAction(raw []byte, secret [32]byte, runtimeInstanceID string) (string,
	*relayWindowsCapacityCutoverSignal, error) {
	if secret == [32]byte{} || !validHexID(runtimeInstanceID, 64) || len(raw) > relayWindowsFrameLimit {
		return "", nil, errRelayHostObservationDenied
	}
	if bytes.Equal(raw, []byte(`{"operation":"capacity-idle"}`)) {
		return "", nil, nil
	}
	if bytes.Equal(raw, []byte(`{"operation":"capacity-busy"}`)) {
		return "", nil, errRelayWindowsCapacityBusy
	}
	if bytes.Contains(raw, []byte(`"capacity-cutover-ready"`)) {
		signal, err := decodeRelayWindowsCapacityCutoverSignal(raw, secret, runtimeInstanceID)
		return "", signal, err
	}
	var ready struct {
		Operation         string `json:"operation"`
		Phase             string `json:"phase"`
		IntentDigest      string `json:"intentDigest"`
		OperationID       string `json:"operationID"`
		RuntimeInstanceID string `json:"runtimeInstanceID"`
		MAC               string `json:"mac"`
	}
	if json.Unmarshal(raw, &ready) != nil {
		return "", nil, errRelayHostObservationDenied
	}
	canonical, _ := json.Marshal(ready)
	if !bytes.Equal(raw, canonical) || ready.Operation != "capacity-ready" || ready.Phase != "RUNTIME_REBOUND" ||
		!validHexID(ready.IntentDigest, 64) || !validHexID(ready.OperationID, 64) ||
		ready.OperationID == relayCapacityZeroDigest ||
		ready.RuntimeInstanceID != runtimeInstanceID || !validHexID(ready.MAC, 64) ||
		!hmac.Equal([]byte(ready.MAC), []byte(relayWindowsSchemaMAC(secret, relayWindowsSchemaWaitDomain,
			ready.Phase, ready.IntentDigest, ready.OperationID, ready.RuntimeInstanceID))) {
		return "", nil, errRelayHostObservationDenied
	}
	return ready.OperationID, nil, nil
}

// exchangeSchema is deliberately internal. The native Host lane routes these
// frames only after an operator-triggered rebound; the signed challenge binds
// a fresh capacity observation to the exact F and schema state.
func (session *relayWindowsOrdinaryAuthoritySession) exchangeSchema(ctx context.Context,
	store *membershipStore, kind string, f relayHostAuthorityHead, state relayCapacitySchemaState,
	operationID, preparedDigest string) (relayWindowsSchemaChallenge, relayWindowsSchemaResponse, error) {
	var deniedChallenge relayWindowsSchemaChallenge
	var deniedResponse relayWindowsSchemaResponse
	if session == nil || session.client == nil || session.secret == [32]byte{} ||
		store == nil || !f.valid() || !validHexID(operationID, 64) ||
		!validHexID(preparedDigest, 64) || !session.binding.valid() ||
		(kind != "SCHEMA_PREPARE" && kind != "SCHEMA_CONFIRM") {
		return deniedChallenge, deniedResponse, errRelayHostObservationDenied
	}
	if kind == "SCHEMA_PREPARE" && (state != relayCapacitySchemaAbsent || preparedDigest != relayCapacityZeroDigest) ||
		kind == "SCHEMA_CONFIRM" && (state != relayCapacitySchemaEmpty || preparedDigest == relayCapacityZeroDigest) {
		return deniedChallenge, deniedResponse, errRelayHostObservationDenied
	}
	if err := session.observeCapacity(ctx, store); err != nil {
		return deniedChallenge, deniedResponse, err
	}
	raw, err := session.client.exchangeFrame(ctx, []byte(`{"operation":"schema-challenge"}`))
	var challenge relayWindowsSchemaChallenge
	if err != nil || len(raw) > relayWindowsFrameLimit || json.Unmarshal(raw, &challenge) != nil {
		return deniedChallenge, deniedResponse, errRelayHostObservationDenied
	}
	canonical, _ := json.Marshal(challenge)
	issued, issuedErr := strconv.ParseInt(challenge.IssuedAtMS, 10, 64)
	expires, expiresErr := strconv.ParseInt(challenge.ExpiresAtMS, 10, 64)
	if !bytes.Equal(raw, canonical) || challenge.Operation != "schema-challenge" ||
		challenge.RuntimeInstanceID != session.client.discovery.runtimeID ||
		!validHexID(challenge.SessionNonce, 64) || !validHexID(challenge.ObservationDigest, 64) ||
		challenge.State != string(state) || challenge.FRevision != strconv.FormatInt(f.Revision, 10) ||
		challenge.FOperation != f.Operation || challenge.FDigest != f.Digest ||
		issuedErr != nil || expiresErr != nil || expires-issued != 3000 ||
		time.Now().UnixMilli() >= expires || !validHexID(challenge.MAC, 64) ||
		!hmac.Equal([]byte(challenge.MAC), []byte(relayWindowsSchemaMAC(session.secret, relayWindowsSchemaChallengeDomain, challenge.fields()...))) {
		return deniedChallenge, deniedResponse, errRelayHostObservationDenied
	}
	requestNonce, err := randomHex(32)
	if err != nil {
		return deniedChallenge, deniedResponse, errRelayHostObservationDenied
	}
	request := relayWindowsSchemaRequest{WireVersion: "1", Kind: kind,
		RuntimeInstanceID: challenge.RuntimeInstanceID, SessionNonce: challenge.SessionNonce,
		RequestNonce: requestNonce, OperationID: operationID, State: string(state),
		FRevision: challenge.FRevision, FOperation: f.Operation, FDigest: f.Digest,
		DDLDigest: relayWindowsCapacitySchemaDDLDigest(), PreparedDigest: preparedDigest,
		ObservationDigest: challenge.ObservationDigest}
	request.MAC = relayWindowsSchemaMAC(session.secret, relayWindowsSchemaRequestDomain, request.fields()...)
	body, err := json.Marshal(request)
	if err != nil || len(body) > relayWindowsFrameLimit {
		return deniedChallenge, deniedResponse, errRelayHostObservationDenied
	}
	raw, err = session.client.exchangeFrame(ctx, body)
	var response relayWindowsSchemaResponse
	if err != nil || len(raw) > relayWindowsFrameLimit || json.Unmarshal(raw, &response) != nil {
		return deniedChallenge, deniedResponse, errRelayHostObservationDenied
	}
	canonical, _ = json.Marshal(response)
	expectedKind := "SCHEMA_PREPARED"
	if kind == "SCHEMA_CONFIRM" {
		expectedKind = "SCHEMA_CONFIRMED"
	}
	responseFields := response.relayWindowsSchemaRequest
	responseFields.Kind = expectedKind
	responseFields.MAC = ""
	if !bytes.Equal(raw, canonical) || response.Kind != expectedKind ||
		response.WireVersion != request.WireVersion || response.RuntimeInstanceID != request.RuntimeInstanceID ||
		response.SessionNonce != request.SessionNonce || response.RequestNonce != request.RequestNonce ||
		response.OperationID != request.OperationID || response.State != request.State ||
		response.FRevision != request.FRevision || response.FOperation != request.FOperation ||
		response.FDigest != request.FDigest || response.DDLDigest != request.DDLDigest ||
		response.PreparedDigest != request.PreparedDigest || response.ObservationDigest != request.ObservationDigest ||
		!validHexID(response.RecordDigest, 64) || !validHexID(response.MAC, 64) ||
		!hmac.Equal([]byte(response.MAC), []byte(relayWindowsSchemaMAC(session.secret, relayWindowsSchemaResponseDomain,
			append(responseFields.fields(), response.RecordDigest)...))) {
		return deniedChallenge, deniedResponse, errRelayHostObservationDenied
	}
	return challenge, response, nil
}

// This adapter is called only after an authenticated Host capacity-wait signal.
// It makes no decision to initialize S/C during ordinary startup.
func (session *relayWindowsOrdinaryAuthoritySession) prepareCapacitySchema(ctx context.Context,
	store *membershipStore, operationID string) (*relayWindowsCapacitySchemaPermit, error) {
	if session == nil || !session.binding.valid() || !validHexID(operationID, 64) ||
		operationID == relayCapacityZeroDigest {
		return nil, errRelayHostObservationDenied
	}
	scope := relaypolicy.FriendCodeScope{RelayID: session.binding.RelayID, GenerationID: session.binding.Generation}
	return store.prepareRelayWindowsCapacitySchemaPermit(ctx, scope, func(ctx context.Context,
		f relayHostAuthorityHead, state relayCapacitySchemaState, ddl string) (relayWindowsCapacitySchemaReceipt, error) {
		challenge, response, err := session.exchangeSchema(ctx, store, "SCHEMA_PREPARE", f, state, operationID, relayCapacityZeroDigest)
		if err != nil {
			return relayWindowsCapacitySchemaReceipt{}, err
		}
		return relayWindowsCapacitySchemaReceipt{operationID: operationID, preparedDigest: response.RecordDigest,
			runtimeInstanceID: challenge.RuntimeInstanceID, hostSessionID: session.schemaHostSessionID(),
			challengeNonce: challenge.SessionNonce, observationDigest: challenge.ObservationDigest,
			ddlDigest: ddl, f: f, state: state, deadline: time.Now().Add(5 * time.Second)}, nil
	})
}

func (session *relayWindowsOrdinaryAuthoritySession) confirmCapacitySchema(ctx context.Context,
	store *membershipStore, permit *relayWindowsCapacitySchemaPermit) error {
	if session == nil {
		return errRelayHostObservationDenied
	}
	return store.confirmRelayWindowsCapacitySchemaPermit(ctx, permit,
		session.client.discovery.runtimeID, session.schemaHostSessionID(),
		func(ctx context.Context, permit *relayWindowsCapacitySchemaPermit) error {
			challenge, _, err := session.exchangeSchema(ctx, store, "SCHEMA_CONFIRM", permit.f,
				relayCapacitySchemaEmpty, permit.operation, permit.prepared)
			if err != nil || challenge.SessionNonce == permit.prepareChallenge {
				return errRelayHostObservationDenied
			}
			return nil
		})
}
