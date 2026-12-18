//go:build windows

package main

import (
	"bytes"
	"crypto/hmac"
	"encoding/json"
	"errors"
)

var errWindowsRelayCapacityResources = errors.New("Windows Relay scoped resources are unavailable")

const (
	windowsRelayResourcesPlanDomain      = "pawtalk/relay-capacity/windows-resources-plan/v1"
	windowsRelayResourcesRequestDomain   = "pawtalk/relay-capacity/windows-resources-request/v1"
	windowsRelayResourcesResponseDomain  = "pawtalk/relay-capacity/windows-resources-response/v1"
	windowsRelayResourcesOfferDomain     = "pawtalk/relay-capacity/windows-resources-offer/v1"
	windowsRelayResourcesClaimDomain     = "pawtalk/relay-capacity/windows-resources-claim/v1"
	windowsRelayResourcesConfirmedDomain = "pawtalk/relay-capacity/windows-resources-confirmed/v1"
)

type windowsRelayResourcesRequest struct {
	Operation         string `json:"operation"`
	Nonce             string `json:"nonce"`
	RuntimeInstanceID string `json:"runtimeInstanceID"`
	SessionNonce      string `json:"sessionNonce"`
	PlanDigest        string `json:"planDigest"`
	MAC               string `json:"mac"`
}

type windowsRelayResourcesClaim struct {
	Operation         string `json:"operation"`
	Nonce             string `json:"nonce"`
	RuntimeInstanceID string `json:"runtimeInstanceID"`
	SessionNonce      string `json:"sessionNonce"`
	PlanDigest        string `json:"planDigest"`
	OfferDigest       string `json:"offerDigest"`
	MAC               string `json:"mac"`
}

type windowsRelayResourcesHandles struct {
	Payload         string `json:"payload"`
	Broker          string `json:"broker"`
	CheckpointPipe  string `json:"checkpointPipe"`
	CheckpointStage string `json:"checkpointStage"`
}

type windowsRelayResourcesOfferFrame struct {
	Operation         string                       `json:"operation"`
	Nonce             string                       `json:"nonce"`
	RuntimeInstanceID string                       `json:"runtimeInstanceID"`
	SessionNonce      string                       `json:"sessionNonce"`
	PlanDigest        string                       `json:"planDigest"`
	RelayID           string                       `json:"relayID"`
	RelayGeneration   string                       `json:"relayGeneration"`
	StateBinding      string                       `json:"stateBinding"`
	Handles           windowsRelayResourcesHandles `json:"handles"`
	MAC               string                       `json:"mac"`
}

func windowsRelayResourcesPlanDigest(plan map[string]any) (string, error) {
	raw, err := json.Marshal(plan)
	if err != nil || len(raw) > windowsRelayFrameLimit {
		return "", errWindowsRelayCapacityResources
	}
	return windowsRelayCapacityRecordDigest(windowsRelayResourcesPlanDomain, raw), nil
}

func windowsRelayResourcesSign[T any](value T, secret [32]byte, domain string) ([]byte, error) {
	if secret == [32]byte{} {
		return nil, errWindowsRelayCapacityResources
	}
	// Every wire type has MAC as its final field. Its canonical preimage is
	// the same JSON object without that field, as on the Server.
	raw, err := json.Marshal(value)
	if err != nil || rejectDuplicateJSON(raw) != nil {
		return nil, errWindowsRelayCapacityResources
	}
	var object map[string]any
	if json.Unmarshal(raw, &object) != nil {
		return nil, errWindowsRelayCapacityResources
	}
	delete(object, "mac")
	payload, err := json.Marshal(object)
	if err != nil {
		return nil, errWindowsRelayCapacityResources
	}
	object["mac"] = windowsRelayCapacityRecordMAC(secret, domain, payload)
	return json.Marshal(object)
}

func windowsRelayResourcesVerify(raw []byte, secret [32]byte, domain string, exactFields int) (map[string]any, bool) {
	if len(raw) == 0 || len(raw) > windowsRelayFrameLimit || secret == [32]byte{} ||
		rejectDuplicateJSON(raw) != nil || !windowsRelayCapacityJournalCanonical(raw) {
		return nil, false
	}
	var object map[string]any
	if json.Unmarshal(raw, &object) != nil || len(object) != exactFields {
		return nil, false
	}
	claimed, ok := object["mac"].(string)
	if !ok || !windowsRelayCapacityRecordHex(claimed, false) {
		return nil, false
	}
	delete(object, "mac")
	payload, err := json.Marshal(object)
	if err != nil || !hmac.Equal([]byte(claimed), []byte(windowsRelayCapacityRecordMAC(secret, domain, payload))) {
		return nil, false
	}
	object["mac"] = claimed
	canonical, _ := json.Marshal(object)
	return object, bytes.Equal(raw, canonical)
}

func windowsRelayResourcesCurrentV2Empty(session *windowsRelayCommunityAuthoritySession,
	snapshot *windowsRelayCapacitySignedSnapshot) bool {
	if session == nil || snapshot == nil || snapshot.f.state != "EMPTY" {
		return false
	}
	session.mu.Lock()
	sequence := session.capacitySequence
	raw := bytes.Clone(session.capacityObserved)
	session.mu.Unlock()
	if sequence != snapshot.sequence {
		return false
	}
	var observed struct {
		WireVersion string `json:"wireVersion"`
		Schema      string `json:"schema"`
	}
	return json.Unmarshal(raw, &observed) == nil && observed.WireVersion == "2" && observed.Schema == "EMPTY"
}
