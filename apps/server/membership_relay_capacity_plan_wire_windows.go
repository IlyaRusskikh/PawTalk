//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

const relayWindowsCapacityPlanSessionDomain = "pawtalk/relay-capacity/windows-plan-session/v1\n"
const relayWindowsCapacityPlanResponseDomain = "pawtalk/relay-capacity/windows-plan-response/v1"

// This nonce identifies one Host bootstrap session. It is not persisted or
// transferred to another process and does not authorize Relay OPEN.
func relayWindowsCapacityPlanSessionNonce(secret [32]byte, runtime string) string {
	if secret == [32]byte{} || !relayCapacityHex(runtime, false) {
		return ""
	}
	mac := hmac.New(sha256.New, secret[:])
	_, _ = mac.Write([]byte(relayWindowsCapacityPlanSessionDomain + runtime))
	return hex.EncodeToString(mac.Sum(nil))
}

func decodeRelayWindowsCapacityLaunchPlanResponse(raw []byte, nonce, runtime, session, relayID,
	generation string, secret [32]byte) (*relayCapacityLaunchPlan, error) {
	if len(raw) == 0 || len(raw) > relayWindowsFrameLimit || secret == [32]byte{} ||
		!relayCapacityHex(nonce, false) || !relayCapacityHex(runtime, false) ||
		!relayCapacityHex(session, false) || !relayCapacityHex(relayID, false) ||
		!relayCapacityHex(generation, false) ||
		session != relayWindowsCapacityPlanSessionNonce(secret, runtime) {
		return nil, fmt.Errorf("response scope: %w", errRelayWindowsCapacityWire)
	}
	var response map[string]any
	if json.Unmarshal(raw, &response) != nil || !relayCapacityFields(response,
		[]string{"operation", "nonce", "runtimeInstanceID", "sessionNonce", "plan", "mac"}) ||
		relayCapacityString(response, "operation") != "capacity-launch-plan-result" ||
		relayCapacityString(response, "nonce") != nonce ||
		relayCapacityString(response, "runtimeInstanceID") != runtime ||
		relayCapacityString(response, "sessionNonce") != session {
		return nil, fmt.Errorf("response fields: %w", errRelayWindowsCapacityWire)
	}
	canonical, err := json.Marshal(response)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, fmt.Errorf("response encoding: %w", errRelayWindowsCapacityWire)
	}
	payload, err := relayCapacityPayload(response, "mac")
	if err != nil || !relayCapacityValidMAC(relayCapacityString(response, "mac"), secret,
		relayWindowsCapacityPlanResponseDomain, payload) {
		return nil, fmt.Errorf("response authentication: %w", errRelayWindowsCapacityWire)
	}
	plan, ok := response["plan"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("response plan: %w", errRelayWindowsCapacityWire)
	}
	planRaw, err := json.Marshal(plan)
	if err != nil {
		return nil, fmt.Errorf("response plan encoding: %w", errRelayWindowsCapacityWire)
	}
	selected, err := decodeRelayCapacityLaunchPlan(planRaw, relayID, generation, runtime, session)
	if err != nil {
		return nil, fmt.Errorf("response plan validation: %w", errRelayWindowsCapacityWire)
	}
	return selected, nil
}

// The existing exact-process Windows Host session carries only a read-only
// operator choice here. Later policy, broker and S/C gates remain independent.
func (session *relayWindowsOrdinaryAuthoritySession) readCapacityLaunchPlan(ctx context.Context) (*relayCapacityLaunchPlan, error) {
	if session == nil || session.client == nil || session.client.discovery == nil ||
		session.secret == [32]byte{} || session.genesis != "" || !session.binding.valid() ||
		ctx == nil || ctx.Err() != nil || !session.client.discovery.current() {
		return nil, fmt.Errorf("session: %w", errRelayWindowsCapacityWire)
	}
	runtime := session.client.discovery.runtimeID
	sessionNonce := relayWindowsCapacityPlanSessionNonce(session.secret, runtime)
	if !relayCapacityHex(sessionNonce, false) {
		return nil, fmt.Errorf("session nonce: %w", errRelayWindowsCapacityWire)
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil || random == [32]byte{} {
		return nil, fmt.Errorf("request nonce: %w", errRelayWindowsCapacityWire)
	}
	nonce := hex.EncodeToString(random[:])
	request, _ := json.Marshal(struct {
		Operation string `json:"operation"`
		Nonce     string `json:"nonce"`
	}{"capacity-launch-plan", nonce})
	reply, err := session.client.exchangeFrame(ctx, request)
	if err != nil || ctx.Err() != nil || !session.client.discovery.current() {
		return nil, fmt.Errorf("host exchange: %w", errRelayWindowsCapacityWire)
	}
	selected, err := decodeRelayWindowsCapacityLaunchPlanResponse(reply, nonce, runtime, sessionNonce,
		session.binding.RelayID, session.binding.Generation, session.secret)
	if err != nil {
		return nil, fmt.Errorf("response validation: %w", err)
	}
	return selected, nil
}
