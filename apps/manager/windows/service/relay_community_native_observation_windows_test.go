//go:build windows

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"pawtalk/manager-host/relayfloor"
)

func testWindowsRelayNativeOrdinaryObservation(t *testing.T, binding windowsRelayWorkerBinding,
	secret [32]byte, head relayfloor.Head, now time.Time) []byte {
	t.Helper()
	issued, expires := now.Add(-time.Second).UnixMilli(), now.Add(4*time.Second).UnixMilli()
	nonce := strings.Repeat("1", 64)
	fields := []string{binding.Project, binding.RelayID, binding.Generation, binding.RuntimeID,
		nonce, "1", head.Operation, head.Digest,
		strconv.FormatInt(issued, 10), strconv.FormatInt(expires, 10)}
	mac, err := windowsRelayHostFrameMAC(secret, windowsRelayObservationRequestDomain, fields)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(map[string]any{"operation": "observe", "request": map[string]any{
		"project": binding.Project, "relayId": binding.RelayID, "generation": binding.Generation,
		"runtimeId": binding.RuntimeID, "nonce": nonce,
		"head":       map[string]any{"revision": 1, "operation": head.Operation, "digest": head.Digest},
		"issuedAtMs": issued, "expiresAtMs": expires, "mac": hex.EncodeToString(mac),
	}})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestWindowsRelayNativeOrdinaryObservationReadOnlyExactF(t *testing.T) {
	floor, err := relayfloor.Decode(testWindowsFloorRaw())
	if err != nil {
		t.Fatal(err)
	}
	_, binding, secret := fixtureWindowsRelayNativeTransition(t)
	view := windowsRelayNativeFloorView{floor: floor}
	request := testWindowsRelayNativeOrdinaryObservation(t, binding, secret, floor.Authority.Committed, time.Now())
	reads := 0
	read := func(context.Context) (windowsRelayNativeFloorView, error) { reads++; return view, nil }
	live := func() bool { return true }
	response, err := answerWindowsRelayNativeOrdinaryObservation(t.Context(), request, binding, secret, live, read)
	if err != nil || reads != 1 {
		t.Fatalf("current native F observation failed: %v, reads=%d", err, reads)
	}
	var decoded struct {
		MAC string `json:"mac"`
	}
	if json.Unmarshal(response, &decoded) != nil || !windowsRelayLaunchHex(decoded.MAC, 64) {
		t.Fatal("unsigned native F response")
	}
	for _, variant := range []string{"dead peer", "peer lost during read", "foreign runtime", "foreign F", "protocol 3", "pending F", "genesis unspent", "write command", "expired"} {
		t.Run(variant, func(t *testing.T) {
			candidate, selected, current, peer := request, binding, view, live
			readCount := 0
			switch variant {
			case "dead peer":
				peer = func() bool { return false }
			case "peer lost during read":
				peer = func() bool { return readCount == 0 }
			case "foreign runtime":
				selected.RuntimeID = strings.Repeat("e", 32)
			case "foreign F":
				current.floor.Authority.Committed.Digest = strings.Repeat("0", 64)
			case "protocol 3":
				current.floor.MinimumProtocol = 3
			case "pending F":
				pending := current.floor.Authority.Committed
				current.floor.Authority.Pending = &pending
			case "genesis unspent":
				unspent := true
				current.floor.Authority.GenesisAvailable = &unspent
			case "write command":
				candidate = []byte(strings.Replace(string(request), `"observe"`, `"genesis"`, 1))
			case "expired":
				candidate = testWindowsRelayNativeOrdinaryObservation(t, binding, secret, floor.Authority.Committed, time.Now().Add(-time.Hour))
			}
			if _, err := answerWindowsRelayNativeOrdinaryObservation(t.Context(), candidate, selected, secret,
				peer, func(context.Context) (windowsRelayNativeFloorView, error) {
					readCount++
					return current, nil
				}); err == nil {
				t.Fatal("unqualified F observation accepted")
			}
			if variant == "write command" && readCount != 0 {
				t.Fatal("write request reached protected F reader")
			}
		})
	}
}

func TestWindowsRelayNativeOrdinarySessionObservationSequence(t *testing.T) {
	floor, err := relayfloor.Decode(testWindowsFloorRaw())
	if err != nil {
		t.Fatal(err)
	}
	_, binding, _ := fixtureWindowsRelayNativeTransition(t)
	runtimeID := strings.Repeat("d", 64)
	var session *windowsRelayCommunityAuthoritySession
	session, err = newWindowsRelayCommunityAuthoritySession(runtimeID, binding, "",
		func(ctx context.Context, request []byte, live func() bool) ([]byte, error) {
			return answerWindowsRelayNativeOrdinaryObservation(ctx, request, session.binding, session.secret,
				live, func(context.Context) (windowsRelayNativeFloorView, error) {
					return windowsRelayNativeFloorView{floor: floor}, nil
				})
		})
	if err != nil {
		t.Fatal(err)
	}
	defer session.clear()
	live := func() bool { return true }
	bootstrap := []byte(`{"operation":"bootstrap","runtimeInstanceID":"` + runtimeID + `"}`)
	if _, err := session.handle(t.Context(), bootstrap, live); err != nil {
		t.Fatal(err)
	}
	request := testWindowsRelayNativeOrdinaryObservation(t, binding, session.secret, floor.Authority.Committed, time.Now())
	if reply, err := session.handle(t.Context(), request, live); err != nil || !strings.Contains(string(reply), `"mac":"`) {
		t.Fatalf("ordinary signed F observation failed: %s %v", reply, err)
	}
	challenge, err := session.handle(t.Context(), []byte(`{"operation":"capacity-challenge"}`), live)
	var ticket struct {
		Nonce string `json:"nonce"`
	}
	if err != nil || json.Unmarshal(challenge, &ticket) != nil || !windowsRelayLaunchHex(ticket.Nonce, 64) {
		t.Fatalf("capacity challenge failed: %s %v", challenge, err)
	}
	observation, _ := json.Marshal(struct {
		WireVersion string `json:"wireVersion"`
		F           any    `json:"f"`
		Schema      string `json:"schema"`
		S           any    `json:"s"`
		C           any    `json:"c"`
	}{"2", map[string]string{"revision": "1", "operation": floor.Authority.Committed.Operation,
		"digest": floor.Authority.Committed.Digest}, "ABSENT", nil, nil})
	frame := windowsRelayCapacityObservationFrame{Operation: "capacity-observe", Nonce: ticket.Nonce,
		Observation: observation, MAC: windowsRelayCapacityObservationMAC(session.secret, ticket.Nonce, observation)}
	wire, _ := json.Marshal(frame)
	if reply, err := session.handle(t.Context(), wire, live); err != nil || !strings.Contains(string(reply), `"capacity-observed"`) {
		t.Fatalf("ordinary S/C observation failed: %s %v", reply, err)
	}
	if _, err := session.handle(t.Context(), []byte(`{"operation":"transition"}`), live); err == nil {
		t.Fatal("native session forwarded an authority mutation")
	}
}
