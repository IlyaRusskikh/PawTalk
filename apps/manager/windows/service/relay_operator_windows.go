package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strings"
)

const windowsRelayOperatorCommandLimit = 768
const windowsRelayOperatorRequestDomain = "pawtalk-relay-operator-assignment-request-v1"
const windowsRelayOperatorReplyDomain = "pawtalk-relay-operator-assignment-reply-v1"

type windowsRelayOperatorCommand struct {
	Action           string                    `json:"action"`
	Binding          string                    `json:"binding"`
	DeviceID         string                    `json:"deviceId"`
	ExpectedRevision uint64                    `json:"expectedRevision"`
	Head             windowsRelayAuthorityHead `json:"head"`
	Operation        string                    `json:"operation"`
	RuntimeID        string                    `json:"runtimeId"`
	Scopes           uint8                     `json:"scopes"`
}

func parseWindowsRelayOperatorCommand(raw string) (windowsRelayOperatorCommand, bool) {
	var command windowsRelayOperatorCommand
	if len(raw) > windowsRelayOperatorCommandLimit || json.Unmarshal([]byte(raw), &command) != nil ||
		!command.Head.valid() || !windowsRelayLaunchHex(command.DeviceID, 64) || command.DeviceID == strings.Repeat("0", 64) ||
		!windowsRelayLaunchHex(command.Operation, 64) || command.Operation == strings.Repeat("0", 64) || command.Operation == command.Head.Operation ||
		!windowsRelayLaunchHex(command.RuntimeID, 32) || command.RuntimeID == strings.Repeat("0", 32) || command.ExpectedRevision > 1<<53-1 || command.Scopes > 63 {
		return windowsRelayOperatorCommand{}, false
	}
	switch command.Action {
	case "show":
		if command.Scopes != 0 || command.ExpectedRevision != 0 || command.Binding != "" {
			return windowsRelayOperatorCommand{}, false
		}
	case "set", "revoke":
		if !windowsRelayLaunchHex(command.Binding, 64) || command.Binding == strings.Repeat("0", 64) ||
			(command.Action == "revoke") != (command.Scopes == 0) {
			return windowsRelayOperatorCommand{}, false
		}
	default:
		return windowsRelayOperatorCommand{}, false
	}
	canonical, err := json.Marshal(command)
	return command, err == nil && string(canonical) == raw
}

func controlWindowsRelayChildOperator(ctx context.Context, host *windowsRelayHostPipe, binding windowsRelayWorkerBinding,
	stateBinding string, secret [32]byte, raw string) []byte {
	command, ok := parseWindowsRelayOperatorCommand(raw)
	if !ok || command.RuntimeID != binding.RuntimeID || secret == ([32]byte{}) || ctx.Err() != nil {
		return nil
	}
	frame := make([]byte, 211, 243)
	frame[0] = 6
	if _, err := rand.Read(frame[1:33]); err != nil {
		return nil
	}
	if command.Action != "show" {
		frame[33] = 1
	}
	frame[34] = command.Scopes
	binary.BigEndian.PutUint64(frame[35:43], command.ExpectedRevision)
	binary.BigEndian.PutUint64(frame[43:51], command.Head.Revision)
	_, _ = hex.Decode(frame[51:83], []byte(command.Head.Operation))
	_, _ = hex.Decode(frame[83:115], []byte(command.Head.Digest))
	_, _ = hex.Decode(frame[115:147], []byte(command.Operation))
	_, _ = hex.Decode(frame[147:179], []byte(command.DeviceID))
	_, _ = hex.Decode(frame[179:211], []byte(command.Binding))
	mac := windowsRelayRuntimeMAC(secret, windowsRelayOperatorRequestDomain, binding, hex.EncodeToString(frame))
	frame = append(frame, mac...)
	result, _ := observeWindowsRelayChildRuntimeOffer(ctx, host, binding, stateBinding, secret, frame, windowsRelayOperatorReplyDomain)
	return result
}
