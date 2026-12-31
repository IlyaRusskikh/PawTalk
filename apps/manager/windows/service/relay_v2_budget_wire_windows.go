//go:build windows

package main

import (
	"bytes"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"strconv"
)

const windowsRelayV2BudgetFrameLimit = 8192

type windowsRelayV2BudgetFrame struct {
	Version      int                        `json:"version"`
	Binding      windowsRelayWorkerBinding  `json:"binding"`
	Head         windowsRelayAuthorityHead  `json:"head"`
	Operation    string                     `json:"operation"`
	Nonce        string                     `json:"nonce"`
	Key          string                     `json:"key,omitempty"`
	Policy       map[string]any             `json:"policy,omitempty"`
	PolicyDigest string                     `json:"policyDigest"`
	Successor    *windowsRelayAuthorityHead `json:"successor,omitempty"`
	MAC          string                     `json:"mac"`
}

type windowsRelayV2BudgetBrokerFrame struct {
	windowsRelayV2BudgetFrame
	MaxEnvelopeBytes string `json:"maxEnvelopeBytes"`
}

func windowsRelayV2BudgetBrokerFields(frame windowsRelayV2BudgetBrokerFrame) []string {
	return append(windowsRelayV2BudgetFrameFields(frame.windowsRelayV2BudgetFrame, true), frame.MaxEnvelopeBytes)
}

func makeWindowsRelayV2BudgetBrokerRequest(binding windowsRelayWorkerBinding,
	head, successor windowsRelayAuthorityHead, operation, nonce string, policy map[string]any,
	maxEnvelopeBytes string, secret [32]byte) ([]byte, error) {
	envelope, valid := windowsRelayV2PositiveDecimal(maxEnvelopeBytes)
	if !valid || envelope > 256<<10 || secret == [32]byte{} {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	digest, err := windowsRelayV2BudgetSplitDigest(binding.RelayID, binding.Generation, policy)
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	frame := windowsRelayV2BudgetBrokerFrame{windowsRelayV2BudgetFrame: windowsRelayV2BudgetFrame{
		Version: 1, Binding: binding, Head: head, Operation: operation, Nonce: nonce,
		Key: hex.EncodeToString(secret[:]), Policy: policy, PolicyDigest: digest, Successor: &successor,
	}, MaxEnvelopeBytes: maxEnvelopeBytes}
	if !windowsRelayV2BudgetFrameScope(frame.windowsRelayV2BudgetFrame, true) {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	proof, err := windowsRelayHostFrameMAC(secret, "pawtalk-relay-v2-budget-broker-request-v1",
		windowsRelayV2BudgetBrokerFields(frame))
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	frame.MAC = hex.EncodeToString(proof)
	raw, err := json.Marshal(frame)
	if err != nil || len(raw)+1 > windowsRelayV2BudgetFrameLimit {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	return append(raw, '\n'), nil
}

func verifyWindowsRelayV2BudgetBrokerResponse(request, response []byte,
	secret [32]byte) (windowsRelayAuthorityHead, error) {
	var denied windowsRelayAuthorityHead
	requestFields := []string{"version", "binding", "head", "operation", "nonce", "key",
		"successor", "policy", "policyDigest", "maxEnvelopeBytes", "mac"}
	responseFields := []string{"version", "binding", "head", "operation", "nonce",
		"successor", "policyDigest", "maxEnvelopeBytes", "mac"}
	if secret == [32]byte{} || len(request) < 2 || len(request) > windowsRelayV2BudgetFrameLimit ||
		len(response) < 2 || len(response) > windowsRelayV2BudgetFrameLimit ||
		request[len(request)-1] != '\n' || response[len(response)-1] != '\n' ||
		rejectDuplicateJSON(request[:len(request)-1]) != nil ||
		rejectDuplicateJSON(response[:len(response)-1]) != nil ||
		!windowsRelayMigrationExactObject(request[:len(request)-1], requestFields...) ||
		!windowsRelayMigrationExactObject(response[:len(response)-1], responseFields...) {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	for _, raw := range [][]byte{request[:len(request)-1], response[:len(response)-1]} {
		var nested map[string]json.RawMessage
		if json.Unmarshal(raw, &nested) != nil ||
			!windowsRelayMigrationExactObject(nested["binding"], "project", "relayId", "generation", "runtimeId") ||
			!windowsRelayMigrationExactObject(nested["head"], "revision", "operation", "digest") ||
			!windowsRelayMigrationExactObject(nested["successor"], "revision", "operation", "digest") {
			return denied, errWindowsRelayV2BudgetPolicy
		}
	}
	var sent, received windowsRelayV2BudgetBrokerFrame
	if json.Unmarshal(request, &sent) != nil || json.Unmarshal(response, &received) != nil ||
		!windowsRelayV2BudgetFrameScope(sent.windowsRelayV2BudgetFrame, true) ||
		!windowsRelayV2BudgetFrameScope(received.windowsRelayV2BudgetFrame, true) ||
		sent.Key != hex.EncodeToString(secret[:]) || received.Key != "" || received.Policy != nil ||
		received.Binding != sent.Binding || received.Head != sent.Head ||
		received.Operation != sent.Operation || received.Nonce != sent.Nonce ||
		received.PolicyDigest != sent.PolicyDigest || *received.Successor != *sent.Successor ||
		received.MaxEnvelopeBytes != sent.MaxEnvelopeBytes {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	canonical, err := json.Marshal(sent)
	if err != nil || !bytes.Equal(canonical, request[:len(request)-1]) ||
		!windowsRelayLaunchHex(sent.MAC, 64) || !windowsRelayLaunchHex(received.MAC, 64) {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	for _, check := range []struct {
		frame  windowsRelayV2BudgetBrokerFrame
		domain string
	}{
		{sent, "pawtalk-relay-v2-budget-broker-request-v1"},
		{received, "pawtalk-relay-v2-budget-broker-response-v1"},
	} {
		proof, err := windowsRelayHostFrameMAC(secret, check.domain, windowsRelayV2BudgetBrokerFields(check.frame))
		actual, _ := hex.DecodeString(check.frame.MAC)
		if err != nil || !hmac.Equal(proof, actual) {
			return denied, errWindowsRelayV2BudgetPolicy
		}
	}
	return *received.Successor, nil
}

func windowsRelayV2BudgetDomain(commit, response bool) string {
	phase := "plan"
	if commit {
		phase = "commit"
	}
	part := "request"
	if response {
		part = "response"
	}
	return "pawtalk-relay-v2-budget-" + phase + "-" + part + "-v1"
}

func windowsRelayV2BudgetFrameFields(frame windowsRelayV2BudgetFrame, successor bool) []string {
	fields := []string{frame.Binding.Project, frame.Binding.RelayID, frame.Binding.Generation,
		frame.Binding.RuntimeID, frame.Nonce, "1", strconv.FormatUint(frame.Head.Revision, 10),
		frame.Head.Operation, frame.Head.Digest, frame.Operation, frame.PolicyDigest}
	if successor && frame.Successor != nil {
		fields = append(fields, strconv.FormatUint(frame.Successor.Revision, 10),
			frame.Successor.Operation, frame.Successor.Digest)
	}
	return fields
}

func windowsRelayV2BudgetFrameScope(frame windowsRelayV2BudgetFrame, commit bool) bool {
	return frame.Version == 1 && windowsRelayFloorProject.MatchString(frame.Binding.Project) &&
		windowsRelayLaunchHex(frame.Binding.RelayID, 64) &&
		windowsRelayLaunchHex(frame.Binding.Generation, 64) &&
		windowsRelayLaunchHex(frame.Binding.RuntimeID, 32) && frame.Head.valid() &&
		frame.Head.Revision < 1<<53-1 && windowsRelayLaunchHex(frame.Operation, 64) &&
		frame.Operation != frame.Head.Operation && windowsRelayLaunchHex(frame.Nonce, 64) &&
		windowsRelayLaunchHex(frame.PolicyDigest, 64) &&
		(!commit && frame.Successor == nil || commit && frame.Successor != nil &&
			frame.Successor.valid() && frame.Successor.Revision == frame.Head.Revision+1 &&
			frame.Successor.Operation == frame.Operation)
}

func makeWindowsRelayV2BudgetWorkerRequest(binding windowsRelayWorkerBinding,
	head windowsRelayAuthorityHead, operation, nonce string, policy map[string]any,
	successor *windowsRelayAuthorityHead, secret [32]byte) ([]byte, error) {
	if secret == [32]byte{} {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	digest, err := windowsRelayV2BudgetSplitDigest(binding.RelayID, binding.Generation, policy)
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	frame := windowsRelayV2BudgetFrame{Version: 1, Binding: binding, Head: head,
		Operation: operation, Nonce: nonce, Key: hex.EncodeToString(secret[:]), Policy: policy,
		PolicyDigest: digest, Successor: successor}
	commit := successor != nil
	if !windowsRelayV2BudgetFrameScope(frame, commit) {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	proof, err := windowsRelayHostFrameMAC(secret, windowsRelayV2BudgetDomain(commit, false),
		windowsRelayV2BudgetFrameFields(frame, commit))
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	frame.MAC = hex.EncodeToString(proof)
	raw, err := json.Marshal(frame)
	if err != nil || len(raw)+1 > windowsRelayV2BudgetFrameLimit {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	return append(raw, '\n'), nil
}

func verifyWindowsRelayV2BudgetWorkerResponse(request, response []byte, secret [32]byte,
	commit bool) (windowsRelayAuthorityHead, error) {
	var denied windowsRelayAuthorityHead
	requestFields := []string{"version", "binding", "head", "operation", "nonce", "key", "policy", "policyDigest", "mac"}
	if commit {
		requestFields = append(requestFields, "successor")
	}
	responseFields := []string{"version", "binding", "head", "operation", "nonce", "policyDigest", "successor", "mac"}
	if secret == [32]byte{} || len(request) < 2 || len(request) > windowsRelayV2BudgetFrameLimit ||
		len(response) < 2 || len(response) > windowsRelayV2BudgetFrameLimit ||
		request[len(request)-1] != '\n' || response[len(response)-1] != '\n' ||
		rejectDuplicateJSON(request[:len(request)-1]) != nil ||
		rejectDuplicateJSON(response[:len(response)-1]) != nil ||
		!windowsRelayMigrationExactObject(request[:len(request)-1], requestFields...) ||
		!windowsRelayMigrationExactObject(response[:len(response)-1], responseFields...) {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	for _, raw := range [][]byte{request[:len(request)-1], response[:len(response)-1]} {
		var nested map[string]json.RawMessage
		if json.Unmarshal(raw, &nested) != nil ||
			!windowsRelayMigrationExactObject(nested["binding"], "project", "relayId", "generation", "runtimeId") ||
			!windowsRelayMigrationExactObject(nested["head"], "revision", "operation", "digest") {
			return denied, errWindowsRelayV2BudgetPolicy
		}
		if len(nested["successor"]) > 0 &&
			!windowsRelayMigrationExactObject(nested["successor"], "revision", "operation", "digest") {
			return denied, errWindowsRelayV2BudgetPolicy
		}
	}
	var sent, received windowsRelayV2BudgetFrame
	if json.Unmarshal(request, &sent) != nil || json.Unmarshal(response, &received) != nil ||
		!windowsRelayV2BudgetFrameScope(sent, commit) ||
		!windowsRelayV2BudgetFrameScope(received, true) ||
		sent.Key != hex.EncodeToString(secret[:]) || received.Key != "" || received.Policy != nil ||
		received.Binding != sent.Binding || received.Head != sent.Head ||
		received.Operation != sent.Operation || received.Nonce != sent.Nonce ||
		received.PolicyDigest != sent.PolicyDigest ||
		commit && *received.Successor != *sent.Successor {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	digest, err := windowsRelayV2BudgetSplitDigest(sent.Binding.RelayID, sent.Binding.Generation, sent.Policy)
	if err != nil || digest != sent.PolicyDigest {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	canonical, err := json.Marshal(sent)
	if err != nil || !bytes.Equal(canonical, request[:len(request)-1]) ||
		!windowsRelayLaunchHex(sent.MAC, 64) || !windowsRelayLaunchHex(received.MAC, 64) {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	proof, err := windowsRelayHostFrameMAC(secret, windowsRelayV2BudgetDomain(commit, false),
		windowsRelayV2BudgetFrameFields(sent, commit))
	if err != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	actual, _ := hex.DecodeString(sent.MAC)
	if !hmac.Equal(actual, proof) {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	proof, err = windowsRelayHostFrameMAC(secret, windowsRelayV2BudgetDomain(commit, true),
		windowsRelayV2BudgetFrameFields(received, true))
	if err != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	actual, _ = hex.DecodeString(received.MAC)
	if !hmac.Equal(actual, proof) {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	return *received.Successor, nil
}
