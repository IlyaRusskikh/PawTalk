//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
)

const relayWindowsRestartFRequestDomain = "pawtalk/relay-capacity/windows-restart-f-request/v1"
const relayWindowsRestartFResponseDomain = "pawtalk/relay-capacity/windows-restart-f-response/v1"

type relayWindowsRestartFRequest struct {
	Operation          string `json:"operation"`
	Nonce              string `json:"nonce"`
	ObservationNonce   string `json:"observationNonce"`
	RuntimeInstanceID  string `json:"runtimeInstanceID"`
	SourceFRevision    string `json:"sourceFRevision"`
	SourceFOperation   string `json:"sourceFOperation"`
	SourceFHead        string `json:"sourceFHead"`
	SourceCRevision    string `json:"sourceCRevision"`
	SourceCDigest      string `json:"sourceCDigest"`
	SourceSDigest      string `json:"sourceSDigest"`
	BrokerBudgetDigest string `json:"brokerBudgetDigest"`
	MAC                string `json:"mac"`
}

func (request relayWindowsRestartFRequest) fields() []string {
	return []string{request.Operation, request.Nonce, request.ObservationNonce,
		request.RuntimeInstanceID, request.SourceFRevision, request.SourceFOperation,
		request.SourceFHead, request.SourceCRevision, request.SourceCDigest,
		request.SourceSDigest, request.BrokerBudgetDigest}
}

type relayWindowsRestartFResponse struct {
	Operation                string `json:"operation"`
	Nonce                    string `json:"nonce"`
	ObservationNonce         string `json:"observationNonce"`
	RuntimeInstanceID        string `json:"runtimeInstanceID"`
	Phase                    string `json:"phase"`
	RenewOperationID         string `json:"renewOperationID"`
	IntentDigest             string `json:"intentDigest"`
	PredecessorRetiredDigest string `json:"predecessorRetiredDigest"`
	MAC                      string `json:"mac"`
}

func (response relayWindowsRestartFResponse) fields() []string {
	return []string{response.Operation, response.Nonce, response.ObservationNonce,
		response.RuntimeInstanceID, response.Phase, response.RenewOperationID,
		response.IntentDigest, response.PredecessorRetiredDigest}
}

func decodeRelayWindowsRestartFResponse(raw []byte, request relayWindowsRestartFRequest,
	secret [32]byte) (relayWindowsRestartFResponse, bool) {
	var response relayWindowsRestartFResponse
	if secret == [32]byte{} || len(raw) == 0 || len(raw) > relayWindowsFrameLimit ||
		json.Unmarshal(raw, &response) != nil || response.Operation != "capacity-restart-f-result" ||
		response.Nonce != request.Nonce || response.ObservationNonce != request.ObservationNonce ||
		response.RuntimeInstanceID != request.RuntimeInstanceID || response.Phase != "RESTART_F_INTENT" ||
		!validHexID(response.RenewOperationID, 64) || !validHexID(response.IntentDigest, 64) ||
		!validHexID(response.PredecessorRetiredDigest, 64) || !validHexID(response.MAC, 64) {
		return relayWindowsRestartFResponse{}, false
	}
	canonical, _ := json.Marshal(response)
	return response, bytes.Equal(raw, canonical) && hmac.Equal([]byte(response.MAC),
		[]byte(relayWindowsSchemaMAC(secret, relayWindowsRestartFResponseDomain, response.fields()...)))
}

func relayWindowsRestartLocalState(raw []byte, binding relayHostBinding) (
	relayHostAuthorityHead, uint64, string, string, string, bool) {
	var observation map[string]any
	if json.Unmarshal(raw, &observation) != nil || relayCapacityString(observation, "wireVersion") != "3" ||
		relayCapacityString(observation, "schema") != "POPULATED" || !binding.valid() {
		return relayHostAuthorityHead{}, 0, "", "", "", false
	}
	f, fok := observation["f"].(map[string]any)
	s, sok := observation["s"].(map[string]any)
	c, cok := observation["c"].(map[string]any)
	budgets, bok := observation["brokerBudgets"].(map[string]any)
	if !fok || !sok || !cok || !bok || relayCapacityString(budgets, "state") != "PINNED" {
		return relayHostAuthorityHead{}, 0, "", "", "", false
	}
	revision, e1 := strconv.ParseInt(relayCapacityString(f, "revision"), 10, 64)
	cRevision, e2 := strconv.ParseUint(relayCapacityString(c, "commandRevision"), 10, 64)
	serverS, e3 := json.Marshal(s)
	broker, e4 := json.Marshal(budgets)
	head := relayHostAuthorityHead{Revision: revision, Operation: relayCapacityString(f, "operation"),
		Digest: relayCapacityString(f, "digest")}
	cDigest := relayCapacityString(c, "commandDigest")
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || !head.valid() ||
		!validHexID(cDigest, 64) || cRevision == 0 || cRevision > relayHostSafeInteger ||
		relayCapacityString(s, "relayID") != binding.RelayID ||
		relayCapacityString(s, "relayGeneration") != binding.Generation {
		return relayHostAuthorityHead{}, 0, "", "", "", false
	}
	return head, cRevision, cDigest,
		relayCapacityDigest("pawtalk/relay-capacity/restart-server-s/v1", serverS),
		relayCapacityDigest("pawtalk/relay-capacity/broker-budget/v1", broker), true
}

// Request only a closed successor F transition. Host first proves that the
// predecessor process was retired and binds one intent to this new session.
func (session *relayWindowsOrdinaryAuthoritySession) getRestartF(ctx context.Context,
	store *membershipStore) (*windowsRelayCapacityRestartPermit, error) {
	if session == nil || session.client == nil || session.secret == [32]byte{} ||
		session.genesis != "" || store == nil || ctx == nil || ctx.Err() != nil ||
		!session.client.discovery.current() {
		return nil, errRelayCapacityLifecycle
	}
	observationNonce, err := session.observeCapacityNonceMode(ctx, store, true)
	if err != nil {
		return nil, fmt.Errorf("RESTART_F_OBSERVE: %w", errRelayCapacityLifecycle)
	}
	local, err := readRelayWindowsCapacityProofObservation(ctx, store, session.binding)
	if err != nil {
		return nil, fmt.Errorf("RESTART_F_LOCAL: %w", errRelayCapacityLifecycle)
	}
	f, cRevision, cDigest, sDigest, budgetDigest, ok := relayWindowsRestartLocalState(local, session.binding)
	if !ok {
		return nil, fmt.Errorf("RESTART_F_STATE: %w", errRelayCapacityLifecycle)
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == [32]byte{} {
		return nil, errRelayCapacityLifecycle
	}
	request := relayWindowsRestartFRequest{Operation: "capacity-restart-f",
		Nonce: hex.EncodeToString(nonce[:]), ObservationNonce: observationNonce,
		RuntimeInstanceID: session.client.discovery.runtimeID,
		SourceFRevision:   strconv.FormatInt(f.Revision, 10), SourceFOperation: f.Operation,
		SourceFHead: f.Digest, SourceCRevision: strconv.FormatUint(cRevision, 10),
		SourceCDigest: cDigest, SourceSDigest: sDigest, BrokerBudgetDigest: budgetDigest}
	request.MAC = relayWindowsSchemaMAC(session.secret, relayWindowsRestartFRequestDomain, request.fields()...)
	wire, err := json.Marshal(request)
	if err != nil || len(wire) > relayWindowsFrameLimit {
		return nil, errRelayCapacityLifecycle
	}
	reply, err := session.client.exchangeFrame(ctx, wire)
	if err != nil || ctx.Err() != nil || !session.client.discovery.current() {
		return nil, fmt.Errorf("RESTART_F_HOST: %w", errRelayCapacityLifecycle)
	}
	response, ok := decodeRelayWindowsRestartFResponse(reply, request, session.secret)
	if !ok {
		return nil, fmt.Errorf("RESTART_F_RESPONSE: %w", errRelayCapacityLifecycle)
	}
	return &windowsRelayCapacityRestartPermit{phase: "INTENT", sourceF: f,
		sourceCRevision: cRevision, sourceCDigest: cDigest,
		serverSDigest: sDigest, brokerBudgetDigest: budgetDigest,
		operation: response.RenewOperationID, intentDigest: response.IntentDigest,
		predecessorRetiredDigest: response.PredecessorRetiredDigest}, nil
}
