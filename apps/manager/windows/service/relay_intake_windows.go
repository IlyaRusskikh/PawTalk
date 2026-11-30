package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strings"
)

type windowsRelayAuthorityHead struct {
	Digest    string `json:"digest"`
	Operation string `json:"operation"`
	Revision  uint64 `json:"revision"`
}

func (head windowsRelayAuthorityHead) valid() bool {
	return windowsRelayLaunchHex(head.Digest, 64) && windowsRelayLaunchHex(head.Operation, 64) &&
		head.Revision > 0 && head.Revision <= 1<<53-1
}

type windowsRelayIntakeCommand struct {
	Action    string                    `json:"action"`
	Head      windowsRelayAuthorityHead `json:"head"`
	Operation string                    `json:"operation"`
	RuntimeID string                    `json:"runtimeId"`
}

func parseWindowsRelayIntakeCommand(raw string) (windowsRelayIntakeCommand, bool) {
	var command windowsRelayIntakeCommand
	if len(raw) > windowsRelayInventoryCursorLimit || json.Unmarshal([]byte(raw), &command) != nil ||
		(command.Action != "status" && command.Action != "pause" && command.Action != "resume") ||
		!windowsRelayLaunchHex(command.RuntimeID, 32) || command.RuntimeID == strings.Repeat("0", 32) ||
		!command.Head.valid() ||
		!windowsRelayLaunchHex(command.Operation, 64) || command.Operation == strings.Repeat("0", 64) ||
		command.Operation == command.Head.Operation {
		return windowsRelayIntakeCommand{}, false
	}
	canonical, err := json.Marshal(command)
	return command, err == nil && string(canonical) == raw
}

func controlWindowsRelayChildIntake(ctx context.Context, host *windowsRelayHostPipe, binding windowsRelayWorkerBinding,
	stateBinding string, secret [32]byte, raw string) []byte {
	command, ok := parseWindowsRelayIntakeCommand(raw)
	if !ok || command.RuntimeID != binding.RuntimeID || secret == ([32]byte{}) || ctx.Err() != nil {
		return nil
	}
	frame := make([]byte, 138, 170)
	frame[0] = 5
	if _, err := rand.Read(frame[1:33]); err != nil {
		return nil
	}
	switch command.Action {
	case "pause":
		frame[33] = 1
	case "status":
		frame[33] = 2
	}
	binary.BigEndian.PutUint64(frame[34:42], command.Head.Revision)
	_, _ = hex.Decode(frame[42:74], []byte(command.Head.Operation))
	_, _ = hex.Decode(frame[74:106], []byte(command.Head.Digest))
	_, _ = hex.Decode(frame[106:138], []byte(command.Operation))
	mac := windowsRelayRuntimeMAC(secret, "pawtalk-relay-intake-control-request-v1", binding, hex.EncodeToString(frame))
	frame = append(frame, mac...)
	result, _ := observeWindowsRelayChildRuntimeOffer(ctx, host, binding, stateBinding, secret, frame, "pawtalk-relay-intake-control-reply-v1")
	return result
}

func windowsRelayRuntimeMAC(secret [32]byte, domain string, binding windowsRelayWorkerBinding, fields ...string) []byte {
	mac := hmac.New(sha256.New, secret[:])
	all := append([]string{domain, binding.Project, binding.RelayID, binding.Generation, binding.RuntimeID}, fields...)
	for _, value := range all {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(value)))
		mac.Write(size[:])
		mac.Write([]byte(value))
	}
	return mac.Sum(nil)
}
