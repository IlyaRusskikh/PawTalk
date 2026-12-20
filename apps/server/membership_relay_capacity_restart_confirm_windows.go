//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strconv"
)

const relayWindowsRestartFConfirmRequestDomain = "pawtalk/relay-capacity/windows-restart-f-confirm-request/v1"
const relayWindowsRestartFConfirmResponseDomain = "pawtalk/relay-capacity/windows-restart-f-confirm-response/v1"

type relayWindowsRestartFConfirmRequest struct {
	Operation         string `json:"operation"`
	Nonce             string `json:"nonce"`
	ObservationNonce  string `json:"observationNonce"`
	RuntimeInstanceID string `json:"runtimeInstanceID"`
	RenewOperationID  string `json:"renewOperationID"`
	IntentDigest      string `json:"intentDigest"`
	RestartFRevision  string `json:"restartFRevision"`
	RestartFHead      string `json:"restartFHead"`
	MAC               string `json:"mac"`
}

func (request relayWindowsRestartFConfirmRequest) fields() []string {
	return []string{request.Operation, request.Nonce, request.ObservationNonce,
		request.RuntimeInstanceID, request.RenewOperationID, request.IntentDigest,
		request.RestartFRevision, request.RestartFHead}
}

type relayWindowsRestartFConfirmResponse struct {
	Operation           string `json:"operation"`
	Nonce               string `json:"nonce"`
	ObservationNonce    string `json:"observationNonce"`
	RuntimeInstanceID   string `json:"runtimeInstanceID"`
	IntentDigest        string `json:"intentDigest"`
	RestartClosedDigest string `json:"restartClosedDigest"`
	Phase               string `json:"phase"`
	MAC                 string `json:"mac"`
}

func (response relayWindowsRestartFConfirmResponse) fields() []string {
	return []string{response.Operation, response.Nonce, response.ObservationNonce,
		response.RuntimeInstanceID, response.IntentDigest, response.RestartClosedDigest, response.Phase}
}

// Host must observe the exact F successor and unchanged S/C/budgets before
// recording RESTART_CLOSED. This reply grants no Relay owner by itself.
func (session *relayWindowsOrdinaryAuthoritySession) confirmRestartF(ctx context.Context,
	store *membershipStore, permit *windowsRelayCapacityRestartPermit) error {
	if session == nil || session.client == nil || session.secret == [32]byte{} ||
		store == nil || permit == nil || permit.phase != "INTENT" ||
		ctx == nil || ctx.Err() != nil || !session.client.discovery.current() {
		return errRelayCapacityLifecycle
	}
	observationNonce, err := session.observeCapacityNonceMode(ctx, store, true)
	if err != nil {
		return errRelayCapacityLifecycle
	}
	local, err := readRelayWindowsCapacityProofObservation(ctx, store, session.binding)
	if err != nil {
		return errRelayCapacityLifecycle
	}
	f, cRevision, cDigest, sDigest, budgetDigest, ok := relayWindowsRestartLocalState(local, session.binding)
	if !ok || f.Revision != permit.sourceF.Revision+1 || f.Operation != permit.operation ||
		f.Digest == permit.sourceF.Digest || cRevision != permit.sourceCRevision ||
		cDigest != permit.sourceCDigest || sDigest != permit.serverSDigest ||
		budgetDigest != permit.brokerBudgetDigest {
		return errRelayCapacityLifecycle
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil || random == [32]byte{} {
		return errRelayCapacityLifecycle
	}
	request := relayWindowsRestartFConfirmRequest{Operation: "capacity-restart-f-confirm",
		Nonce: hex.EncodeToString(random[:]), ObservationNonce: observationNonce,
		RuntimeInstanceID: session.client.discovery.runtimeID,
		RenewOperationID:  permit.operation, IntentDigest: permit.intentDigest,
		RestartFRevision: strconv.FormatInt(f.Revision, 10), RestartFHead: f.Digest}
	request.MAC = relayWindowsSchemaMAC(session.secret, relayWindowsRestartFConfirmRequestDomain, request.fields()...)
	wire, err := json.Marshal(request)
	if err != nil || len(wire) > relayWindowsFrameLimit {
		return errRelayCapacityLifecycle
	}
	reply, err := session.client.exchangeFrame(ctx, wire)
	if err != nil || ctx.Err() != nil || !session.client.discovery.current() || len(reply) > relayWindowsFrameLimit {
		return errRelayCapacityLifecycle
	}
	var response relayWindowsRestartFConfirmResponse
	if json.Unmarshal(reply, &response) != nil || response.Operation != "capacity-restart-f-confirmed" ||
		response.Nonce != request.Nonce || response.ObservationNonce != observationNonce ||
		response.RuntimeInstanceID != request.RuntimeInstanceID ||
		response.IntentDigest != permit.intentDigest || response.Phase != "RESTART_CLOSED" ||
		!validHexID(response.RestartClosedDigest, 64) || !validHexID(response.MAC, 64) {
		return errRelayCapacityLifecycle
	}
	canonical, _ := json.Marshal(response)
	if !bytes.Equal(reply, canonical) || !hmac.Equal([]byte(response.MAC),
		[]byte(relayWindowsSchemaMAC(session.secret, relayWindowsRestartFConfirmResponseDomain, response.fields()...))) {
		return errRelayCapacityLifecycle
	}
	permit.restartClosedDigest = response.RestartClosedDigest
	permit.phase = "CLOSED"
	return nil
}
