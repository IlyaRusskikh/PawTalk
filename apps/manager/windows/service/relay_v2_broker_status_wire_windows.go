//go:build windows

package main

import (
	"bytes"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"strconv"
)

const windowsRelayV2BrokerStatusBeginRequestDomain = "pawtalk-relay-v2-broker-status-begin-request-v1"
const windowsRelayV2BrokerStatusBeginResponseDomain = "pawtalk-relay-v2-broker-status-begin-response-v1"
const windowsRelayV2BrokerStatusFinishRequestDomain = "pawtalk-relay-v2-broker-status-finish-request-v1"
const windowsRelayV2BrokerStatusFinishResponseDomain = "pawtalk-relay-v2-broker-status-finish-response-v1"

type windowsRelayV2BrokerStatusBegin struct {
	Version     int                       `json:"version"`
	Binding     windowsRelayWorkerBinding `json:"binding"`
	Head        windowsRelayAuthorityHead `json:"head"`
	Nonce       string                    `json:"nonce"`
	IssuedAtMS  int64                     `json:"issuedAtMs"`
	ExpiresAtMS int64                     `json:"expiresAtMs"`
	MAC         string                    `json:"mac"`
}

type windowsRelayV2BrokerStatusBeginEnvelope struct {
	Operation string                          `json:"operation"`
	Request   windowsRelayV2BrokerStatusBegin `json:"request"`
}

func (request windowsRelayV2BrokerStatusBegin) fields() []string {
	return []string{request.Binding.Project, request.Binding.RelayID, request.Binding.Generation,
		request.Binding.RuntimeID, strconv.FormatUint(request.Head.Revision, 10),
		request.Head.Operation, request.Head.Digest, request.Nonce,
		strconv.FormatInt(request.IssuedAtMS, 10), strconv.FormatInt(request.ExpiresAtMS, 10)}
}

func decodeWindowsRelayV2BrokerStatusBegin(raw []byte, binding windowsRelayWorkerBinding,
	secret [32]byte, nowMS int64) (windowsRelayV2BrokerStatusBegin, error) {
	var denied windowsRelayV2BrokerStatusBegin
	if len(raw) < 2 || len(raw) > windowsRelayFrameLimit || secret == [32]byte{} ||
		rejectDuplicateJSON(raw) != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	var envelope windowsRelayV2BrokerStatusBeginEnvelope
	if json.Unmarshal(raw, &envelope) != nil || envelope.Operation != "relay-v2-broker-status-begin-v1" ||
		envelope.Request.Version != 1 || envelope.Request.Binding != binding ||
		!envelope.Request.Head.valid() || !windowsRelayLaunchHex(envelope.Request.Nonce, 64) ||
		!windowsRelayLaunchHex(envelope.Request.MAC, 64) ||
		envelope.Request.IssuedAtMS <= 0 || envelope.Request.IssuedAtMS > nowMS ||
		nowMS >= envelope.Request.ExpiresAtMS || envelope.Request.ExpiresAtMS > 1<<53-1 ||
		envelope.Request.ExpiresAtMS-envelope.Request.IssuedAtMS > 5000 {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(canonical, raw) {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	actual, _ := hex.DecodeString(envelope.Request.MAC)
	expected, err := windowsRelayHostFrameMAC(secret, windowsRelayV2BrokerStatusBeginRequestDomain,
		envelope.Request.fields())
	if err != nil || !hmac.Equal(actual, expected) {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	return envelope.Request, nil
}

type windowsRelayV2BrokerStatusBeginReceipt struct {
	Version     int    `json:"version"`
	Nonce       string `json:"nonce"`
	Challenge   string `json:"challenge"`
	ExpiresAtMS int64  `json:"expiresAtMs"`
	MAC         string `json:"mac"`
}

func makeWindowsRelayV2BrokerStatusBeginReceipt(request windowsRelayV2BrokerStatusBegin,
	challenge string, deadline int64, secret [32]byte) ([]byte, error) {
	if secret == [32]byte{} || !windowsRelayLaunchHex(challenge, 64) ||
		deadline <= request.IssuedAtMS || deadline > request.ExpiresAtMS {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	fields := append(request.fields(), challenge, strconv.FormatInt(deadline, 10))
	proof, err := windowsRelayHostFrameMAC(secret, windowsRelayV2BrokerStatusBeginResponseDomain, fields)
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	return json.Marshal(windowsRelayV2BrokerStatusBeginReceipt{Version: 1, Nonce: request.Nonce,
		Challenge: challenge, ExpiresAtMS: deadline, MAC: hex.EncodeToString(proof)})
}

type windowsRelayV2BrokerStatusFinish struct {
	Version        int                       `json:"version"`
	Binding        windowsRelayWorkerBinding `json:"binding"`
	Head           windowsRelayAuthorityHead `json:"head"`
	Nonce          string                    `json:"nonce"`
	Challenge      string                    `json:"challenge"`
	IssuedAtMS     int64                     `json:"issuedAtMs"`
	ExpiresAtMS    int64                     `json:"expiresAtMs"`
	PhysicalDigest string                    `json:"physicalDigest"`
	BrokerReady    bool                      `json:"brokerReady"`
	MAC            string                    `json:"mac"`
}

type windowsRelayV2BrokerStatusFinishEnvelope struct {
	Operation string                           `json:"operation"`
	Request   windowsRelayV2BrokerStatusFinish `json:"request"`
}

func (request windowsRelayV2BrokerStatusFinish) fields() []string {
	return []string{request.Binding.Project, request.Binding.RelayID, request.Binding.Generation,
		request.Binding.RuntimeID, strconv.FormatUint(request.Head.Revision, 10),
		request.Head.Operation, request.Head.Digest, request.Nonce, request.Challenge,
		strconv.FormatInt(request.IssuedAtMS, 10), strconv.FormatInt(request.ExpiresAtMS, 10),
		request.PhysicalDigest, "1"}
}

func decodeWindowsRelayV2BrokerStatusFinish(raw []byte, binding windowsRelayWorkerBinding,
	secret [32]byte, nowMS int64) (windowsRelayV2BrokerStatusFinish, error) {
	var denied windowsRelayV2BrokerStatusFinish
	if len(raw) < 2 || len(raw) > windowsRelayFrameLimit || secret == [32]byte{} ||
		rejectDuplicateJSON(raw) != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	var envelope windowsRelayV2BrokerStatusFinishEnvelope
	if json.Unmarshal(raw, &envelope) != nil || envelope.Operation != "relay-v2-broker-status-finish-v1" ||
		envelope.Request.Version != 1 || envelope.Request.Binding != binding ||
		!envelope.Request.Head.valid() || !windowsRelayLaunchHex(envelope.Request.Nonce, 64) ||
		!windowsRelayLaunchHex(envelope.Request.Challenge, 64) ||
		!windowsRelayLaunchHex(envelope.Request.PhysicalDigest, 64) ||
		!windowsRelayLaunchHex(envelope.Request.MAC, 64) || !envelope.Request.BrokerReady ||
		envelope.Request.IssuedAtMS <= 0 || envelope.Request.IssuedAtMS > nowMS ||
		nowMS >= envelope.Request.ExpiresAtMS || envelope.Request.ExpiresAtMS > 1<<53-1 ||
		envelope.Request.ExpiresAtMS-envelope.Request.IssuedAtMS > 5000 {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(canonical, raw) {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	actual, _ := hex.DecodeString(envelope.Request.MAC)
	expected, err := windowsRelayHostFrameMAC(secret, windowsRelayV2BrokerStatusFinishRequestDomain,
		envelope.Request.fields())
	if err != nil || !hmac.Equal(actual, expected) {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	return envelope.Request, nil
}

type windowsRelayV2BrokerStatusFinishReceipt struct {
	Version        int    `json:"version"`
	Nonce          string `json:"nonce"`
	Challenge      string `json:"challenge"`
	PhysicalDigest string `json:"physicalDigest"`
	BrokerReady    bool   `json:"brokerReady"`
	MAC            string `json:"mac"`
}

func makeWindowsRelayV2BrokerStatusFinishReceipt(request windowsRelayV2BrokerStatusFinish,
	secret [32]byte) ([]byte, error) {
	if secret == [32]byte{} || !request.BrokerReady {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	proof, err := windowsRelayHostFrameMAC(secret, windowsRelayV2BrokerStatusFinishResponseDomain,
		request.fields())
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	return json.Marshal(windowsRelayV2BrokerStatusFinishReceipt{Version: 1, Nonce: request.Nonce,
		Challenge: request.Challenge, PhysicalDigest: request.PhysicalDigest,
		BrokerReady: true, MAC: hex.EncodeToString(proof)})
}
