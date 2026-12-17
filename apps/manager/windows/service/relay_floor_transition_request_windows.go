//go:build windows

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"

	"pawtalk/manager-host/relayfloor"
)

var errWindowsRelayNativeTransitionRequest = errors.New("native Relay Host transition request was rejected")

const windowsRelayTransitionRequestDomain = "pawtalk-relay-host-transition-request-v1"
const windowsRelayTransitionResponseDomain = "pawtalk-relay-host-transition-response-v1"
const windowsRelayGenesisRequestDomain = "pawtalk-relay-host-genesis-request-v1"
const windowsRelayGenesisResponseDomain = "pawtalk-relay-host-genesis-response-v1"
const windowsRelayObservationRequestDomain = "pawtalk-relay-host-observation-request-v1"
const windowsRelayObservationResponseDomain = "pawtalk-relay-host-observation-response-v1"
const windowsRelayNativeOperationDomain = "pawtalk/windows/native-relay-floor-operation/v1"
const windowsRelayHostMaxSafeInteger = 1<<53 - 1

type windowsRelayNativeTransitionRequest struct {
	Project, RelayID, Generation, RuntimeID, Nonce string
	Action, MAC                                    string
	Predecessor, Successor                         relayfloor.Head
	IssuedAtMS, ExpiresAtMS                        uint64
}

type windowsRelayVerifiedTransition struct {
	command        relayfloor.Command
	operation      string
	fields         []string
	deadline       uint64
	responseDomain string
}

// Parse only the already established Server→Host transition contract. This
// verifies the exact device-independent runtime scope and MAC; it does not
// authorize an F mutation. The native writer must verify the live SCM child,
// current F and lifecycle prerequisites before returning a response MAC.
func verifyWindowsRelayNativeTransition(wire []byte, binding windowsRelayWorkerBinding,
	secret [32]byte, nowMS uint64) (windowsRelayVerifiedTransition, error) {
	denied := windowsRelayVerifiedTransition{}
	if len(wire) == 0 || len(wire) > windowsRelayFrameLimit || secret == [32]byte{} ||
		rejectDuplicateJSON(wire) != nil {
		return denied, errWindowsRelayNativeTransitionRequest
	}
	envelope, err := windowsRelayPlanJSONObject(wire)
	if err != nil || len(envelope) != 2 || string(envelope["operation"]) != `"transition"` {
		return denied, errWindowsRelayNativeTransitionRequest
	}
	fields, err := windowsRelayPlanJSONObject(envelope["request"])
	if err != nil || len(fields) != 11 {
		return denied, errWindowsRelayNativeTransitionRequest
	}
	for _, name := range []string{"project", "relayId", "generation", "runtimeId", "nonce", "action",
		"predecessor", "successor", "issuedAtMs", "expiresAtMs", "mac"} {
		if len(fields[name]) == 0 {
			return denied, errWindowsRelayNativeTransitionRequest
		}
	}
	if !windowsRelayNativeTransitionHead(fields["predecessor"]) || !windowsRelayNativeTransitionHead(fields["successor"]) {
		return denied, errWindowsRelayNativeTransitionRequest
	}
	var request windowsRelayNativeTransitionRequest
	if json.Unmarshal(envelope["request"], &request) != nil ||
		request.Project != binding.Project || request.RelayID != binding.RelayID ||
		request.Generation != binding.Generation || request.RuntimeID != binding.RuntimeID ||
		!windowsRelayLaunchHex(request.Nonce, 64) || !windowsRelayLaunchHex(request.MAC, 64) ||
		request.IssuedAtMS == 0 || request.IssuedAtMS > windowsRelayHostMaxSafeInteger ||
		request.ExpiresAtMS > windowsRelayHostMaxSafeInteger ||
		request.ExpiresAtMS <= request.IssuedAtMS || request.ExpiresAtMS-request.IssuedAtMS > 5000 ||
		nowMS < request.IssuedAtMS || nowMS >= request.ExpiresAtMS {
		return denied, errWindowsRelayNativeTransitionRequest
	}
	kind := relayfloor.Kind("")
	switch request.Action {
	case "prepare":
		kind = relayfloor.Prepare
	case "finalize":
		kind = relayfloor.Finalize
	default:
		return denied, errWindowsRelayNativeTransitionRequest
	}
	if !windowsRelayNativeTransitionHeadValue(request.Predecessor) ||
		!windowsRelayNativeTransitionHeadValue(request.Successor) ||
		request.Predecessor.Revision >= windowsRelayHostMaxSafeInteger ||
		request.Successor.Revision != request.Predecessor.Revision+1 ||
		request.Successor.Operation == request.Predecessor.Operation {
		return denied, errWindowsRelayNativeTransitionRequest
	}
	proof := []string{binding.Project, binding.RelayID, binding.Generation, binding.RuntimeID,
		request.Nonce, request.Action, strconv.FormatUint(request.Predecessor.Revision, 10),
		request.Predecessor.Operation, request.Predecessor.Digest,
		strconv.FormatUint(request.Successor.Revision, 10), request.Successor.Operation, request.Successor.Digest,
		strconv.FormatUint(request.IssuedAtMS, 10), strconv.FormatUint(request.ExpiresAtMS, 10)}
	mac, err := windowsRelayHostFrameMAC(secret, windowsRelayTransitionRequestDomain, proof)
	provided, decodeErr := hex.DecodeString(request.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(mac, provided) {
		return denied, errWindowsRelayNativeTransitionRequest
	}
	operationFields := []string{binding.Project, binding.RelayID, binding.Generation, request.Action,
		strconv.FormatUint(request.Predecessor.Revision, 10), request.Predecessor.Operation, request.Predecessor.Digest,
		strconv.FormatUint(request.Successor.Revision, 10), request.Successor.Operation, request.Successor.Digest}
	operationFrame, err := windowsRelayHostFrame(windowsRelayNativeOperationDomain, operationFields)
	if err != nil {
		return denied, errWindowsRelayNativeTransitionRequest
	}
	operation := sha256.Sum256(operationFrame)
	return windowsRelayVerifiedTransition{
		command: relayfloor.Command{Kind: kind, Project: binding.Project, RelayID: binding.RelayID,
			Generation: binding.Generation, Head: request.Predecessor, Successor: request.Successor},
		operation: hex.EncodeToString(operation[:16]), fields: proof, deadline: request.ExpiresAtMS,
		responseDomain: windowsRelayTransitionResponseDomain,
	}, nil
}

type windowsRelayNativeHeadRequest struct {
	Project, RelayID, Generation, RuntimeID, Nonce string
	MAC                                            string
	Head                                           relayfloor.Head
	IssuedAtMS, ExpiresAtMS                        uint64
}

// Genesis spends a one-time F authorization; observation only proves the
// committed head. Neither result grants delivery until the native F and live
// Server state have been checked under the Host operation fence.
func verifyWindowsRelayNativeHeadRequest(wire []byte, binding windowsRelayWorkerBinding,
	secret [32]byte, nowMS uint64) (windowsRelayVerifiedTransition, error) {
	denied := windowsRelayVerifiedTransition{}
	if len(wire) == 0 || len(wire) > windowsRelayFrameLimit || secret == [32]byte{} ||
		rejectDuplicateJSON(wire) != nil {
		return denied, errWindowsRelayNativeTransitionRequest
	}
	envelope, err := windowsRelayPlanJSONObject(wire)
	if err != nil || len(envelope) != 2 {
		return denied, errWindowsRelayNativeTransitionRequest
	}
	var operation string
	if !windowsRelayPlanString(envelope["operation"], &operation) ||
		(operation != "genesis" && operation != "observe") {
		return denied, errWindowsRelayNativeTransitionRequest
	}
	fields, err := windowsRelayPlanJSONObject(envelope["request"])
	if err != nil || len(fields) != 9 {
		return denied, errWindowsRelayNativeTransitionRequest
	}
	for _, name := range []string{"project", "relayId", "generation", "runtimeId", "nonce", "head",
		"issuedAtMs", "expiresAtMs", "mac"} {
		if len(fields[name]) == 0 {
			return denied, errWindowsRelayNativeTransitionRequest
		}
	}
	if !windowsRelayNativeTransitionHead(fields["head"]) {
		return denied, errWindowsRelayNativeTransitionRequest
	}
	var request windowsRelayNativeHeadRequest
	if json.Unmarshal(envelope["request"], &request) != nil ||
		request.Project != binding.Project || request.RelayID != binding.RelayID ||
		request.Generation != binding.Generation || request.RuntimeID != binding.RuntimeID ||
		!windowsRelayLaunchHex(request.Nonce, 64) || !windowsRelayLaunchHex(request.MAC, 64) ||
		!windowsRelayNativeTransitionHeadValue(request.Head) ||
		(operation == "genesis" && request.Head.Revision != 1) ||
		request.IssuedAtMS == 0 || request.IssuedAtMS > windowsRelayHostMaxSafeInteger ||
		request.ExpiresAtMS > windowsRelayHostMaxSafeInteger ||
		request.ExpiresAtMS <= request.IssuedAtMS || request.ExpiresAtMS-request.IssuedAtMS > 5000 ||
		nowMS < request.IssuedAtMS || nowMS >= request.ExpiresAtMS {
		return denied, errWindowsRelayNativeTransitionRequest
	}
	proof := []string{binding.Project, binding.RelayID, binding.Generation, binding.RuntimeID,
		request.Nonce, strconv.FormatUint(request.Head.Revision, 10), request.Head.Operation, request.Head.Digest,
		strconv.FormatUint(request.IssuedAtMS, 10), strconv.FormatUint(request.ExpiresAtMS, 10)}
	requestDomain, responseDomain := windowsRelayObservationRequestDomain, windowsRelayObservationResponseDomain
	if operation == "genesis" {
		requestDomain, responseDomain = windowsRelayGenesisRequestDomain, windowsRelayGenesisResponseDomain
	}
	mac, err := windowsRelayHostFrameMAC(secret, requestDomain, proof)
	provided, decodeErr := hex.DecodeString(request.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(mac, provided) {
		return denied, errWindowsRelayNativeTransitionRequest
	}
	verified := windowsRelayVerifiedTransition{fields: proof, deadline: request.ExpiresAtMS,
		responseDomain: responseDomain, command: relayfloor.Command{Project: binding.Project,
			RelayID: binding.RelayID, Generation: binding.Generation, Head: request.Head}}
	if operation == "genesis" {
		verified.command.Kind = relayfloor.SpendGenesis
		operationFields := []string{binding.Project, binding.RelayID, binding.Generation, operation,
			strconv.FormatUint(request.Head.Revision, 10), request.Head.Operation, request.Head.Digest}
		frame, err := windowsRelayHostFrame(windowsRelayNativeOperationDomain, operationFields)
		if err != nil {
			return denied, errWindowsRelayNativeTransitionRequest
		}
		digest := sha256.Sum256(frame)
		verified.operation = hex.EncodeToString(digest[:16])
	}
	return verified, nil
}

func windowsRelayNativeTransitionHead(raw json.RawMessage) bool {
	fields, err := windowsRelayPlanJSONObject(raw)
	return err == nil && len(fields) == 3 && len(fields["revision"]) != 0 &&
		len(fields["operation"]) != 0 && len(fields["digest"]) != 0
}

func windowsRelayNativeTransitionHeadValue(head relayfloor.Head) bool {
	return head.Revision > 0 && head.Revision <= windowsRelayHostMaxSafeInteger &&
		windowsRelayLaunchHex(head.Operation, 64) && windowsRelayLaunchHex(head.Digest, 64)
}

func windowsRelayHostFrame(domain string, fields []string) ([]byte, error) {
	var frame []byte
	for _, field := range append([]string{domain}, fields...) {
		if len(field) > windowsRelayFrameLimit {
			return nil, errWindowsRelayNativeTransitionRequest
		}
		frame = binary.BigEndian.AppendUint32(frame, uint32(len(field)))
		frame = append(frame, field...)
	}
	return frame, nil
}

func windowsRelayHostFrameMAC(secret [32]byte, domain string, fields []string) ([]byte, error) {
	frame, err := windowsRelayHostFrame(domain, fields)
	if err != nil {
		return nil, err
	}
	digest := hmac.New(sha256.New, secret[:])
	_, _ = digest.Write(frame)
	return digest.Sum(nil), nil
}
