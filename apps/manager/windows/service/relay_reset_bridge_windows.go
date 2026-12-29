package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const windowsRelayResetPeerFrameLimit = 4096

// The stopped Server and Host worker exchange private, bounded frames. The
// supervisor does not interpret reset authority receipts; the Host worker and
// Server independently authenticate them. It does enforce frame shape, order,
// retirement checks and completion before reporting success.
func bridgeWindowsRelayResetPeers(hostIn io.Writer, hostOut io.Reader, serverIn io.Writer, serverOut io.Reader,
	verify func() (string, error)) ([]string, error) {
	return bridgeWindowsRelayResetPeersWithHook(hostIn, hostOut, serverIn, serverOut, verify, nil)
}

func bridgeWindowsRelayResetPeersWithHook(hostIn io.Writer, hostOut io.Reader, serverIn io.Writer, serverOut io.Reader,
	verify func() (string, error), after func(int, string, []byte) error) ([]string, error) {
	if hostIn == nil || hostOut == nil || serverIn == nil || serverOut == nil || verify == nil {
		return nil, errWindowsRelayResetPlan
	}
	input := bufio.NewReaderSize(serverOut, windowsRelayResetPeerFrameLimit+1)
	var operations []string
	for exchanges := 0; exchanges < 6; exchanges++ {
		line, err := input.ReadSlice('\n')
		if err != nil || len(line) < 2 || len(line) > windowsRelayResetPeerFrameLimit {
			return operations, fmt.Errorf("read stopped Server reset frame: %w", errors.Join(errWindowsRelayResetPlan, err))
		}
		frame := line[:len(line)-1]
		fields, err := windowsRelayPlanJSONObject(frame)
		if err != nil {
			return operations, errWindowsRelayResetPlan
		}
		var operation string
		if !windowsRelayPlanString(fields["operation"], &operation) ||
			(len(operations) == 0 && operation != "isolated") {
			return operations, errWindowsRelayResetPlan
		}
		switch operation {
		case "isolated", "complete":
			var mac string
			if !windowsRelayResetExactObject(frame, "operation", "mac") ||
				!windowsRelayPlanString(fields["mac"], &mac) || !windowsRelayLaunchHex(mac, 64) ||
				(operation == "isolated" && len(operations) != 0) {
				return operations, errWindowsRelayResetPlan
			}
		case "reset", "observe":
			// The Host worker verifies the full request; the supervisor only
			// requires an object and a bounded envelope.
			if len(operations) == 0 || !windowsRelayResetExactObject(frame, "operation", "request") {
				return operations, errWindowsRelayResetPlan
			}
			if _, err := windowsRelayPlanJSONObject(fields["request"]); err != nil {
				return operations, errWindowsRelayResetPlan
			}
		default:
			return operations, errWindowsRelayResetPlan
		}
		operations = append(operations, operation)
		if err := writeWindowsRelayWorkerFrame(hostIn, frame); err != nil {
			return operations, err
		}
		if operation == "complete" {
			if extra, err := input.ReadSlice('\n'); len(extra) != 0 || !errors.Is(err, io.EOF) {
				return operations, errWindowsRelayResetPlan
			}
			if err := writeWindowsRelayWorkerFrame(hostIn, []byte(`{"operation":"server-eof"}`)); err != nil {
				return operations, err
			}
			response, checks, err := readWindowsRelayResetVerifiedHost(hostIn, hostOut, verify)
			if err != nil || checks == 0 || !bytes.Equal(response, []byte(`{"operation":"completed"}`)) {
				return operations, errWindowsRelayResetPlan
			}
			return operations, nil
		}
		response, checks, err := readWindowsRelayResetVerifiedHost(hostIn, hostOut, verify)
		if err != nil {
			return operations, err
		}
		if operation == "isolated" {
			if !bytes.Equal(response, []byte(`{"ready":true}`)) {
				return operations, errWindowsRelayResetPlan
			}
		} else if !bytes.Equal(response, []byte(`{"denied":true}`)) {
			var responseFields map[string]json.RawMessage
			responseFields, err = windowsRelayPlanJSONObject(response)
			var mac string
			if err != nil || !windowsRelayResetExactObject(response, "mac") ||
				!windowsRelayPlanString(responseFields["mac"], &mac) || !windowsRelayLaunchHex(mac, 64) || checks < 2 {
				return operations, errWindowsRelayResetPlan
			}
		}
		if after != nil {
			if err := after(len(operations), operation, response); err != nil {
				return operations, err
			}
		}
		if count, err := serverIn.Write(append(bytes.Clone(response), '\n')); err != nil || count != len(response)+1 {
			return operations, errors.Join(errWindowsRelayResetPlan, err)
		}
	}
	return operations, errWindowsRelayResetPlan
}

func readWindowsRelayResetVerifiedHost(hostIn io.Writer, hostOut io.Reader,
	verify func() (string, error)) ([]byte, int, error) {
	for checks := 0; checks < 12; checks++ {
		raw, err := readWindowsRelayWorkerFrame(hostOut)
		if err != nil || !bytes.Equal(raw, []byte(`{"operation":"verify-retirement"}`)) {
			return raw, checks, err
		}
		digest, err := verify()
		if err != nil || !windowsRelayLaunchHex(digest, 64) {
			return nil, checks, errWindowsRelayResetPlan
		}
		proof, _ := json.Marshal(map[string]string{"retirementDigest": digest})
		if err := writeWindowsRelayWorkerFrame(hostIn, proof); err != nil {
			return nil, checks, err
		}
	}
	return nil, 12, errWindowsRelayResetPlan
}
