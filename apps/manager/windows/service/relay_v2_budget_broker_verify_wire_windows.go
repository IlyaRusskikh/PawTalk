//go:build windows

package main

import (
	"bytes"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"strconv"
)

type windowsRelayV2BrokerVerifyFrame struct {
	Version                int                       `json:"version"`
	Binding                windowsRelayWorkerBinding `json:"binding"`
	Head                   windowsRelayAuthorityHead `json:"head"`
	Nonce                  string                    `json:"nonce"`
	Key                    string                    `json:"key,omitempty"`
	Policy                 map[string]any            `json:"policy,omitempty"`
	PolicyDigest           string                    `json:"policyDigest"`
	MaxEnvelopeBytes       string                    `json:"maxEnvelopeBytes"`
	ExpectedPhysicalDigest string                    `json:"expectedPhysicalDigest,omitempty"`
	PhysicalDigest         string                    `json:"physicalDigest,omitempty"`
	ManifestDigest         string                    `json:"manifestDigest,omitempty"`
	BrokerReady            *bool                     `json:"brokerReady,omitempty"`
	MAC                    string                    `json:"mac"`
}

func windowsRelayV2BrokerVerifyFields(frame windowsRelayV2BrokerVerifyFrame,
	response bool) []string {
	fields := []string{frame.Binding.Project, frame.Binding.RelayID, frame.Binding.Generation,
		frame.Binding.RuntimeID, strconv.FormatUint(frame.Head.Revision, 10),
		frame.Head.Operation, frame.Head.Digest, frame.Nonce, frame.PolicyDigest,
		frame.MaxEnvelopeBytes, frame.ExpectedPhysicalDigest}
	if response {
		fields = append(fields, frame.ManifestDigest, "1")
	}
	return fields
}

func makeWindowsRelayV2BrokerVerifyRequest(binding windowsRelayWorkerBinding,
	head windowsRelayAuthorityHead, nonce string, policy map[string]any,
	maxEnvelopeBytes, expectedPhysicalDigest string, secret [32]byte) ([]byte, error) {
	if secret == [32]byte{} || !head.valid() || !windowsRelayFloorProject.MatchString(binding.Project) ||
		!windowsRelayLaunchHex(binding.RelayID, 64) ||
		!windowsRelayLaunchHex(binding.Generation, 64) ||
		!windowsRelayLaunchHex(binding.RuntimeID, 32) || !windowsRelayLaunchHex(nonce, 64) {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	envelope, valid := windowsRelayV2PositiveDecimal(maxEnvelopeBytes)
	if !valid || envelope > 256<<10 {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	digest, err := windowsRelayV2BudgetSplitDigest(binding.RelayID, binding.Generation, policy)
	physical, physicalErr := windowsRelayV2PhysicalConfigDigest(digest, maxEnvelopeBytes)
	if err != nil || physicalErr != nil || physical != expectedPhysicalDigest {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	frame := windowsRelayV2BrokerVerifyFrame{Version: 1, Binding: binding, Head: head,
		Nonce: nonce, Key: hex.EncodeToString(secret[:]), Policy: policy,
		PolicyDigest: digest, MaxEnvelopeBytes: maxEnvelopeBytes,
		ExpectedPhysicalDigest: expectedPhysicalDigest}
	proof, err := windowsRelayHostFrameMAC(secret,
		"pawtalk-relay-v2-broker-verify-request-v1", windowsRelayV2BrokerVerifyFields(frame, false))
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

func verifyWindowsRelayV2BrokerVerifyResponse(request, response []byte,
	secret [32]byte) (string, error) {
	if secret == [32]byte{} || len(request) < 2 || len(request) > windowsRelayV2BudgetFrameLimit ||
		len(response) < 2 || len(response) > windowsRelayV2BudgetFrameLimit ||
		request[len(request)-1] != '\n' || response[len(response)-1] != '\n' ||
		rejectDuplicateJSON(request[:len(request)-1]) != nil ||
		rejectDuplicateJSON(response[:len(response)-1]) != nil ||
		!windowsRelayMigrationExactObject(request[:len(request)-1], "version", "binding", "head", "nonce",
			"key", "policy", "policyDigest", "maxEnvelopeBytes", "expectedPhysicalDigest", "mac") ||
		!windowsRelayMigrationExactObject(response[:len(response)-1], "version", "binding", "head",
			"nonce", "policyDigest", "maxEnvelopeBytes", "physicalDigest", "manifestDigest", "brokerReady", "mac") {
		return "", errWindowsRelayV2BudgetPolicy
	}
	for _, raw := range [][]byte{request[:len(request)-1], response[:len(response)-1]} {
		var nested map[string]json.RawMessage
		if json.Unmarshal(raw, &nested) != nil ||
			!windowsRelayMigrationExactObject(nested["binding"], "project", "relayId", "generation", "runtimeId") ||
			!windowsRelayMigrationExactObject(nested["head"], "revision", "operation", "digest") {
			return "", errWindowsRelayV2BudgetPolicy
		}
	}
	var sent, received windowsRelayV2BrokerVerifyFrame
	if json.Unmarshal(request, &sent) != nil || json.Unmarshal(response, &received) != nil ||
		sent.Version != 1 || received.Version != 1 || sent.Key != hex.EncodeToString(secret[:]) ||
		received.Key != "" || received.Policy != nil || received.ExpectedPhysicalDigest != "" ||
		sent.PhysicalDigest != "" || sent.ManifestDigest != "" || sent.BrokerReady != nil ||
		received.BrokerReady == nil || !*received.BrokerReady ||
		received.Binding != sent.Binding || received.Head != sent.Head || received.Nonce != sent.Nonce ||
		received.PolicyDigest != sent.PolicyDigest ||
		received.MaxEnvelopeBytes != sent.MaxEnvelopeBytes ||
		received.PhysicalDigest != sent.ExpectedPhysicalDigest ||
		!windowsRelayLaunchHex(received.ManifestDigest, 64) ||
		!windowsRelayLaunchHex(sent.MAC, 64) || !windowsRelayLaunchHex(received.MAC, 64) {
		return "", errWindowsRelayV2BudgetPolicy
	}
	physical, err := windowsRelayV2PhysicalConfigDigest(sent.PolicyDigest, sent.MaxEnvelopeBytes)
	if err != nil || physical != sent.ExpectedPhysicalDigest {
		return "", errWindowsRelayV2BudgetPolicy
	}
	canonical, err := json.Marshal(sent)
	if err != nil || !bytes.Equal(canonical, request[:len(request)-1]) {
		return "", errWindowsRelayV2BudgetPolicy
	}
	// The response omits the expected digest field but its MAC still binds the
	// exact expectation from the authenticated request.
	received.ExpectedPhysicalDigest = sent.ExpectedPhysicalDigest
	for _, check := range []struct {
		frame    windowsRelayV2BrokerVerifyFrame
		domain   string
		response bool
	}{{sent, "pawtalk-relay-v2-broker-verify-request-v1", false},
		{received, "pawtalk-relay-v2-broker-verify-response-v1", true}} {
		proof, err := windowsRelayHostFrameMAC(secret, check.domain,
			windowsRelayV2BrokerVerifyFields(check.frame, check.response))
		given, _ := hex.DecodeString(check.frame.MAC)
		if err != nil || !hmac.Equal(proof, given) {
			return "", errWindowsRelayV2BudgetPolicy
		}
	}
	return received.ManifestDigest, nil
}
