//go:build windows

package main

import (
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
)

// These frames match the stopped Server preaccept and decision workers. A
// valid frame is only a worker proof; it does not authorize changing Host F.
var errWindowsRelayProtocolMigrationWire = errors.New("Windows Relay protocol migration worker proof was rejected")

const windowsRelayMigrationFrameLimit = 4096

type windowsRelayMigrationKind string

const (
	windowsRelayPreacceptMigration       windowsRelayMigrationKind = "preaccept"
	windowsRelayDecisionMigration        windowsRelayMigrationKind = "decision"
	windowsRelaySuccessorPrekeyMigration windowsRelayMigrationKind = "successor-prekey"
	windowsRelayV2BudgetMigration        windowsRelayMigrationKind = "v2-budget"
	windowsRelayF7LeaseMarkerMigration   windowsRelayMigrationKind = "f7-lease-marker"
)

type windowsRelayMigrationFrame struct {
	Version   int                        `json:"version"`
	Binding   windowsRelayWorkerBinding  `json:"binding"`
	Head      windowsRelayAuthorityHead  `json:"head"`
	Operation string                     `json:"operation"`
	Nonce     string                     `json:"nonce"`
	Key       string                     `json:"key,omitempty"`
	Successor *windowsRelayAuthorityHead `json:"successor,omitempty"`
	MAC       string                     `json:"mac"`
}

func windowsRelayMigrationDomains(kind windowsRelayMigrationKind, commit bool) (string, string, bool) {
	switch kind {
	case windowsRelayPreacceptMigration:
		if commit {
			return "pawtalk-relay-preaccept-commit-request-v1", "pawtalk-relay-preaccept-commit-response-v1", true
		}
		return "pawtalk-relay-preaccept-plan-request-v1", "pawtalk-relay-preaccept-plan-response-v1", true
	case windowsRelayDecisionMigration:
		if commit {
			return "pawtalk-relay-decision-head-commit-request-v1", "pawtalk-relay-decision-head-commit-response-v1", true
		}
		return "pawtalk-relay-decision-head-plan-request-v1", "pawtalk-relay-decision-head-plan-response-v1", true
	case windowsRelaySuccessorPrekeyMigration:
		if commit {
			return "pawtalk-relay-successor-prekey-commit-request-v1", "pawtalk-relay-successor-prekey-commit-response-v1", true
		}
		return "pawtalk-relay-successor-prekey-plan-request-v1", "pawtalk-relay-successor-prekey-plan-response-v1", true
	case windowsRelayF7LeaseMarkerMigration:
		if commit {
			return "pawtalk-relay-f7-lease-marker-commit-request-v1", "pawtalk-relay-f7-lease-marker-commit-response-v1", true
		}
		return "pawtalk-relay-f7-lease-marker-plan-request-v1", "pawtalk-relay-f7-lease-marker-plan-response-v1", true
	default:
		return "", "", false
	}
}

func windowsRelayMigrationFields(frame windowsRelayMigrationFrame, commit bool) []string {
	fields := []string{frame.Binding.Project, frame.Binding.RelayID, frame.Binding.Generation,
		frame.Binding.RuntimeID, frame.Nonce, "1", strconv.FormatUint(frame.Head.Revision, 10),
		frame.Head.Operation, frame.Head.Digest, frame.Operation}
	if commit && frame.Successor != nil {
		fields = append(fields, strconv.FormatUint(frame.Successor.Revision, 10),
			frame.Successor.Operation, frame.Successor.Digest)
	}
	return fields
}

func windowsRelayMigrationScopeValid(frame windowsRelayMigrationFrame, secret [32]byte, commit bool) bool {
	if frame.Version != 1 || secret == [32]byte{} ||
		!windowsRelayFloorProject.MatchString(frame.Binding.Project) ||
		!windowsRelayLaunchHex(frame.Binding.RelayID, 64) ||
		!windowsRelayLaunchHex(frame.Binding.Generation, 64) ||
		!windowsRelayLaunchHex(frame.Binding.RuntimeID, 32) ||
		!frame.Head.valid() || !windowsRelayLaunchHex(frame.Operation, 64) ||
		frame.Operation == frame.Head.Operation || !windowsRelayLaunchHex(frame.Nonce, 64) {
		return false
	}
	if commit {
		return frame.Successor != nil && frame.Head.Revision < 1<<53-1 &&
			frame.Successor.valid() && frame.Successor.Revision == frame.Head.Revision+1 &&
			frame.Successor.Operation == frame.Operation
	}
	return frame.Successor == nil
}

func makeWindowsRelayMigrationWorkerRequest(kind windowsRelayMigrationKind, commit bool,
	binding windowsRelayWorkerBinding, head windowsRelayAuthorityHead, successor *windowsRelayAuthorityHead,
	operation, nonce string, secret [32]byte) ([]byte, error) {
	requestDomain, _, ok := windowsRelayMigrationDomains(kind, commit)
	frame := windowsRelayMigrationFrame{Version: 1, Binding: binding, Head: head,
		Operation: operation, Nonce: nonce, Successor: successor}
	if !ok || !windowsRelayMigrationScopeValid(frame, secret, commit) {
		return nil, errWindowsRelayProtocolMigrationWire
	}
	frame.Key = hex.EncodeToString(secret[:])
	mac, err := windowsRelayHostFrameMAC(secret, requestDomain, windowsRelayMigrationFields(frame, commit))
	if err != nil {
		return nil, errWindowsRelayProtocolMigrationWire
	}
	frame.MAC = hex.EncodeToString(mac)
	encoded, err := json.Marshal(frame)
	if err != nil || len(encoded)+1 > windowsRelayMigrationFrameLimit {
		return nil, errWindowsRelayProtocolMigrationWire
	}
	return append(encoded, '\n'), nil
}

func windowsRelayMigrationExactObject(raw []byte, keys ...string) bool {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || len(object) != len(keys) {
		return false
	}
	for _, key := range keys {
		if len(object[key]) == 0 {
			return false
		}
	}
	return true
}

func verifyWindowsRelayMigrationWorkerResponse(kind windowsRelayMigrationKind, commit bool,
	request []byte, response []byte, secret [32]byte) (windowsRelayAuthorityHead, error) {
	var zero windowsRelayAuthorityHead
	requestDomain, responseDomain, ok := windowsRelayMigrationDomains(kind, commit)
	requestKeys := []string{"version", "binding", "head", "operation", "nonce", "key", "mac"}
	if commit {
		requestKeys = append(requestKeys, "successor")
	}
	if !ok || len(request) < 2 || len(request) > windowsRelayMigrationFrameLimit ||
		request[len(request)-1] != '\n' || rejectDuplicateJSON(request[:len(request)-1]) != nil ||
		!windowsRelayMigrationExactObject(request[:len(request)-1], requestKeys...) ||
		len(response) < 2 || len(response) > windowsRelayMigrationFrameLimit ||
		response[len(response)-1] != '\n' || rejectDuplicateJSON(response[:len(response)-1]) != nil ||
		!windowsRelayMigrationExactObject(response[:len(response)-1], "version", "binding", "head",
			"operation", "nonce", "successor", "mac") {
		return zero, errWindowsRelayProtocolMigrationWire
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(response[:len(response)-1], &fields)
	if !windowsRelayMigrationExactObject(fields["binding"], "project", "relayId", "generation", "runtimeId") ||
		!windowsRelayMigrationExactObject(fields["head"], "revision", "operation", "digest") ||
		!windowsRelayMigrationExactObject(fields["successor"], "revision", "operation", "digest") {
		return zero, errWindowsRelayProtocolMigrationWire
	}
	var requestFields map[string]json.RawMessage
	_ = json.Unmarshal(request[:len(request)-1], &requestFields)
	if !windowsRelayMigrationExactObject(requestFields["binding"], "project", "relayId", "generation", "runtimeId") ||
		!windowsRelayMigrationExactObject(requestFields["head"], "revision", "operation", "digest") ||
		(commit && !windowsRelayMigrationExactObject(requestFields["successor"], "revision", "operation", "digest")) {
		return zero, errWindowsRelayProtocolMigrationWire
	}
	var sent, received windowsRelayMigrationFrame
	if json.Unmarshal(request, &sent) != nil || json.Unmarshal(response, &received) != nil ||
		!windowsRelayMigrationScopeValid(sent, secret, commit) ||
		sent.Key != hex.EncodeToString(secret[:]) || !windowsRelayLaunchHex(sent.MAC, 64) ||
		!windowsRelayMigrationScopeValid(received, secret, true) ||
		received.Binding != sent.Binding || received.Head != sent.Head ||
		received.Operation != sent.Operation || received.Nonce != sent.Nonce ||
		received.Key != "" || received.Successor == nil ||
		(commit && *received.Successor != *sent.Successor) ||
		!windowsRelayLaunchHex(received.MAC, 64) {
		return zero, errWindowsRelayProtocolMigrationWire
	}
	sentProof, _ := hex.DecodeString(sent.MAC)
	sentWant, err := windowsRelayHostFrameMAC(secret, requestDomain,
		windowsRelayMigrationFields(sent, commit))
	if err != nil || !hmac.Equal(sentProof, sentWant) {
		return zero, errWindowsRelayProtocolMigrationWire
	}
	proof, _ := hex.DecodeString(received.MAC)
	want, err := windowsRelayHostFrameMAC(secret, responseDomain,
		windowsRelayMigrationFields(received, true))
	if err != nil || !hmac.Equal(proof, want) {
		return zero, errWindowsRelayProtocolMigrationWire
	}
	return *received.Successor, nil
}

func windowsRelayMigrationVerifyHeadDomains(kind windowsRelayMigrationKind) (string, string, bool) {
	switch kind {
	case windowsRelayPreacceptMigration:
		return "pawtalk-relay-preaccept-verify-head-request-v1", "pawtalk-relay-preaccept-verify-head-response-v1", true
	case windowsRelayDecisionMigration:
		return "pawtalk-relay-decision-verify-head-request-v1", "pawtalk-relay-decision-verify-head-response-v1", true
	case windowsRelaySuccessorPrekeyMigration:
		return "pawtalk-relay-successor-prekey-verify-head-request-v1", "pawtalk-relay-successor-prekey-verify-head-response-v1", true
	case windowsRelayV2BudgetMigration:
		return "pawtalk-relay-v2-budget-verify-head-request-v1", "pawtalk-relay-v2-budget-verify-head-response-v1", true
	case windowsRelayF7LeaseMarkerMigration:
		return "pawtalk-relay-f7-lease-marker-verify-head-request-v1", "pawtalk-relay-f7-lease-marker-verify-head-response-v1", true
	default:
		return "", "", false
	}
}

func makeWindowsRelayMigrationVerifyHeadRequest(kind windowsRelayMigrationKind,
	binding windowsRelayWorkerBinding, head windowsRelayAuthorityHead,
	nonce string, secret [32]byte) ([]byte, error) {
	requestDomain, _, known := windowsRelayMigrationVerifyHeadDomains(kind)
	frame := windowsRelayMigrationFrame{Version: 1, Binding: binding, Head: head,
		Operation: head.Operation, Nonce: nonce, Key: hex.EncodeToString(secret[:])}
	if !known || secret == [32]byte{} || !head.valid() ||
		!windowsRelayFloorProject.MatchString(binding.Project) ||
		!windowsRelayLaunchHex(binding.RelayID, 64) ||
		!windowsRelayLaunchHex(binding.Generation, 64) ||
		!windowsRelayLaunchHex(binding.RuntimeID, 32) ||
		!windowsRelayLaunchHex(nonce, 64) {
		return nil, errWindowsRelayProtocolMigrationWire
	}
	proof, err := windowsRelayHostFrameMAC(secret, requestDomain, windowsRelayMigrationFields(frame, false))
	if err != nil {
		return nil, errWindowsRelayProtocolMigrationWire
	}
	frame.MAC = hex.EncodeToString(proof)
	raw, err := json.Marshal(frame)
	if err != nil || len(raw)+1 > windowsRelayMigrationFrameLimit {
		return nil, errWindowsRelayProtocolMigrationWire
	}
	return append(raw, '\n'), nil
}

func verifyWindowsRelayMigrationVerifyHeadResponse(kind windowsRelayMigrationKind,
	request, response []byte, secret [32]byte) error {
	requestDomain, responseDomain, known := windowsRelayMigrationVerifyHeadDomains(kind)
	if !known || secret == [32]byte{} || len(request) < 2 || len(request) > windowsRelayMigrationFrameLimit ||
		request[len(request)-1] != '\n' || rejectDuplicateJSON(request[:len(request)-1]) != nil ||
		!windowsRelayMigrationExactObject(request[:len(request)-1], "version", "binding", "head", "operation", "nonce", "key", "mac") ||
		len(response) < 2 || len(response) > windowsRelayMigrationFrameLimit ||
		response[len(response)-1] != '\n' || rejectDuplicateJSON(response[:len(response)-1]) != nil ||
		!windowsRelayMigrationExactObject(response[:len(response)-1], "version", "binding", "head", "operation", "nonce", "mac") {
		return errWindowsRelayProtocolMigrationWire
	}
	for _, raw := range [][]byte{request[:len(request)-1], response[:len(response)-1]} {
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil ||
			!windowsRelayMigrationExactObject(fields["binding"], "project", "relayId", "generation", "runtimeId") ||
			!windowsRelayMigrationExactObject(fields["head"], "revision", "operation", "digest") {
			return errWindowsRelayProtocolMigrationWire
		}
	}
	var sent, received windowsRelayMigrationFrame
	if json.Unmarshal(request, &sent) != nil || json.Unmarshal(response, &received) != nil ||
		sent.Version != 1 || received.Version != 1 || sent.Head != received.Head ||
		sent.Binding != received.Binding || sent.Nonce != received.Nonce ||
		sent.Operation != sent.Head.Operation || received.Operation != received.Head.Operation ||
		sent.Successor != nil || received.Successor != nil || received.Key != "" ||
		sent.Key != hex.EncodeToString(secret[:]) || !windowsRelayLaunchHex(sent.MAC, 64) ||
		!windowsRelayLaunchHex(received.MAC, 64) {
		return errWindowsRelayProtocolMigrationWire
	}
	for _, frame := range []windowsRelayMigrationFrame{sent, received} {
		if !frame.Head.valid() || !windowsRelayFloorProject.MatchString(frame.Binding.Project) ||
			!windowsRelayLaunchHex(frame.Binding.RelayID, 64) ||
			!windowsRelayLaunchHex(frame.Binding.Generation, 64) ||
			!windowsRelayLaunchHex(frame.Binding.RuntimeID, 32) ||
			!windowsRelayLaunchHex(frame.Nonce, 64) {
			return errWindowsRelayProtocolMigrationWire
		}
	}
	actual, _ := hex.DecodeString(sent.MAC)
	want, err := windowsRelayHostFrameMAC(secret, requestDomain, windowsRelayMigrationFields(sent, false))
	if err != nil || !hmac.Equal(actual, want) {
		return errWindowsRelayProtocolMigrationWire
	}
	actual, _ = hex.DecodeString(received.MAC)
	want, err = windowsRelayHostFrameMAC(secret, responseDomain, windowsRelayMigrationFields(received, false))
	if err != nil || !hmac.Equal(actual, want) {
		return errWindowsRelayProtocolMigrationWire
	}
	return nil
}
