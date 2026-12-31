package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestRelayResetWorkerBindsVersionFiveToConfigurationAndReceipt(t *testing.T) {
	plan := testRelayDenyPolicyPlan()
	plan.Protocol = 5
	plan.PolicyDigest = strings.Repeat("6", 64)
	config := relayResetWorkerInput{
		Binding: plan.Binding, PreviousRelayID: plan.Previous.RelayID,
		PreviousGeneration: plan.Previous.GenerationID, Head: plan.Head,
		Nonce: plan.WorkerNonce, Key: strings.Repeat("7", 64),
		DenyPolicy: &relayResetWorkerDenyPolicy{Protocol: 5,
			PreviousHead: plan.PreviousHead, PolicyDigest: plan.PolicyDigest},
	}
	decode := func() (relayResetWorkerInput, error) {
		var input bytes.Buffer
		if err := json.NewEncoder(&input).Encode(config); err != nil {
			t.Fatal(err)
		}
		wire := relayResetWorkerPipe{input: bufio.NewReader(&input)}
		parsed, _, err := wire.configuration(t.Context())
		return parsed, err
	}
	parsed, err := decode()
	if err != nil || parsed.Key != "" {
		t.Fatalf("v5 worker configuration rejected or retained key: %v", err)
	}
	secret := [32]byte{1, 2, 3}
	receipt := func(protocol int) string {
		t.Helper()
		parsed.DenyPolicy.Protocol = protocol
		var output bytes.Buffer
		wire := relayResetWorkerPipe{output: &output}
		if err := wire.receipt(t.Context(), parsed, secret, "isolated"); err != nil {
			t.Fatal(err)
		}
		var frame relayResetWorkerFrame
		if err := json.Unmarshal(output.Bytes(), &frame); err != nil {
			t.Fatal(err)
		}
		if _, err := hex.DecodeString(frame.MAC); err != nil || frame.Operation != "isolated" {
			t.Fatalf("invalid receipt: %+v, %v", frame, err)
		}
		return frame.MAC
	}
	if receipt(5) == receipt(4) || receipt(6) == receipt(5) {
		t.Fatal("isolation receipt did not bind the selected protocol")
	}
	config.DenyPolicy.Protocol = 6
	if _, err := decode(); err != nil {
		t.Fatalf("F6 reset worker rejected protected protocol: %v", err)
	}
	for _, protocol := range []int{0, 2, 7} {
		config.DenyPolicy.Protocol = protocol
		if _, err := decode(); err == nil {
			t.Fatalf("worker accepted unsupported protocol %d", protocol)
		}
	}
}
