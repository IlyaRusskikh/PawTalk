package main

import (
	"crypto/hmac"
	"encoding/hex"
	"errors"
	"strconv"
)

// These frames are exchanged only over the pinned Server/Host connection.
// A Host challenge must precede every physical observation. The Host owns
// challenge replay protection and consumes a successful status at most once.
const (
	relayV2BrokerStatusBeginOperation       = "relay-v2-broker-status-begin-v1"
	relayV2BrokerStatusFinishOperation      = "relay-v2-broker-status-finish-v1"
	relayV2BrokerStatusBeginRequestDomain   = "pawtalk-relay-v2-broker-status-begin-request-v1"
	relayV2BrokerStatusBeginResponseDomain  = "pawtalk-relay-v2-broker-status-begin-response-v1"
	relayV2BrokerStatusFinishRequestDomain  = "pawtalk-relay-v2-broker-status-finish-request-v1"
	relayV2BrokerStatusFinishResponseDomain = "pawtalk-relay-v2-broker-status-finish-response-v1"
)

var errRelayV2BrokerStatus = errors.New("relay v2 broker status unavailable")

type relayV2BrokerStatusBeginRequest struct {
	Version     int                    `json:"version"`
	Binding     relayHostBinding       `json:"binding"`
	Head        relayHostAuthorityHead `json:"head"`
	Nonce       string                 `json:"nonce"`
	IssuedAtMS  int64                  `json:"issuedAtMs"`
	ExpiresAtMS int64                  `json:"expiresAtMs"`
	MAC         string                 `json:"mac"`
}

type relayV2BrokerStatusBeginResponse struct {
	Version     int    `json:"version"`
	Nonce       string `json:"nonce"`
	Challenge   string `json:"challenge"`
	ExpiresAtMS int64  `json:"expiresAtMs"`
	MAC         string `json:"mac"`
}

type relayV2BrokerStatusFinishRequest struct {
	Version        int                    `json:"version"`
	Binding        relayHostBinding       `json:"binding"`
	Head           relayHostAuthorityHead `json:"head"`
	Nonce          string                 `json:"nonce"`
	Challenge      string                 `json:"challenge"`
	IssuedAtMS     int64                  `json:"issuedAtMs"`
	ExpiresAtMS    int64                  `json:"expiresAtMs"`
	PhysicalDigest string                 `json:"physicalDigest"`
	BrokerReady    bool                   `json:"brokerReady"`
	MAC            string                 `json:"mac"`
}

type relayV2BrokerStatusFinishResponse struct {
	Version        int    `json:"version"`
	Nonce          string `json:"nonce"`
	Challenge      string `json:"challenge"`
	PhysicalDigest string `json:"physicalDigest"`
	BrokerReady    bool   `json:"brokerReady"`
	MAC            string `json:"mac"`
}

func (request relayV2BrokerStatusBeginRequest) valid() bool {
	return request.Version == 1 && request.Binding.valid() && request.Head.valid() &&
		validHexID(request.Nonce, 64) && request.IssuedAtMS > 0 &&
		request.ExpiresAtMS > request.IssuedAtMS &&
		request.ExpiresAtMS-request.IssuedAtMS <= relayHostObservationMaxMillis &&
		request.ExpiresAtMS <= relayHostSafeInteger
}

func (request relayV2BrokerStatusBeginRequest) fields() []string {
	return []string{request.Binding.Project, request.Binding.RelayID, request.Binding.Generation,
		request.Binding.RuntimeID, strconv.FormatInt(request.Head.Revision, 10),
		request.Head.Operation, request.Head.Digest, request.Nonce,
		strconv.FormatInt(request.IssuedAtMS, 10), strconv.FormatInt(request.ExpiresAtMS, 10)}
}

func (request relayV2BrokerStatusBeginRequest) mac(secret [32]byte) ([]byte, error) {
	if secret == [32]byte{} || !request.valid() {
		return nil, errRelayV2BrokerStatus
	}
	return relayHostMAC(secret, append([]string{relayV2BrokerStatusBeginRequestDomain}, request.fields()...)...)
}

func (response relayV2BrokerStatusBeginResponse) verify(secret [32]byte, request relayV2BrokerStatusBeginRequest) bool {
	if response.Version != 1 || response.Nonce != request.Nonce ||
		!validHexID(response.Challenge, 64) || response.ExpiresAtMS <= request.IssuedAtMS ||
		response.ExpiresAtMS > request.ExpiresAtMS || !validHexID(response.MAC, 64) {
		return false
	}
	fields := append(request.fields(), response.Challenge, strconv.FormatInt(response.ExpiresAtMS, 10))
	want, err := relayHostMAC(secret, append([]string{relayV2BrokerStatusBeginResponseDomain}, fields...)...)
	actual, decodeErr := hex.DecodeString(response.MAC)
	return err == nil && decodeErr == nil && hmac.Equal(actual, want)
}

func (request relayV2BrokerStatusFinishRequest) valid() bool {
	return request.Version == 1 && request.Binding.valid() && request.Head.valid() &&
		validHexID(request.Nonce, 64) && validHexID(request.Challenge, 64) &&
		validHexID(request.PhysicalDigest, 64) && request.BrokerReady &&
		request.IssuedAtMS > 0 && request.ExpiresAtMS > request.IssuedAtMS &&
		request.ExpiresAtMS-request.IssuedAtMS <= relayHostObservationMaxMillis &&
		request.ExpiresAtMS <= relayHostSafeInteger
}

func (request relayV2BrokerStatusFinishRequest) fields() []string {
	return []string{request.Binding.Project, request.Binding.RelayID, request.Binding.Generation,
		request.Binding.RuntimeID, strconv.FormatInt(request.Head.Revision, 10),
		request.Head.Operation, request.Head.Digest, request.Nonce, request.Challenge,
		strconv.FormatInt(request.IssuedAtMS, 10), strconv.FormatInt(request.ExpiresAtMS, 10),
		request.PhysicalDigest, "1"}
}

func (request relayV2BrokerStatusFinishRequest) mac(secret [32]byte) ([]byte, error) {
	if secret == [32]byte{} || !request.valid() {
		return nil, errRelayV2BrokerStatus
	}
	return relayHostMAC(secret, append([]string{relayV2BrokerStatusFinishRequestDomain}, request.fields()...)...)
}

func (response relayV2BrokerStatusFinishResponse) verify(secret [32]byte, request relayV2BrokerStatusFinishRequest) bool {
	if response.Version != 1 || response.Nonce != request.Nonce ||
		response.Challenge != request.Challenge || response.PhysicalDigest != request.PhysicalDigest ||
		!response.BrokerReady || !validHexID(response.MAC, 64) {
		return false
	}
	want, err := relayHostMAC(secret, append([]string{relayV2BrokerStatusFinishResponseDomain}, request.fields()...)...)
	actual, decodeErr := hex.DecodeString(response.MAC)
	return err == nil && decodeErr == nil && hmac.Equal(actual, want)
}
