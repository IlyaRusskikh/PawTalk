//go:build windows

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"time"
)

// answerWindowsRelayNativeOrdinaryObservation is deliberately read-only. The
// pinned ordinary SCM child receives a proof of the current native F, never a
// grant, genesis spend, transition, schema permit, or Relay OPEN command.
func answerWindowsRelayNativeOrdinaryObservation(ctx context.Context, request []byte,
	binding windowsRelayWorkerBinding, secret [32]byte, live func() bool,
	readFloor func(context.Context) (windowsRelayNativeFloorView, error)) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || live == nil || !live() || readFloor == nil {
		return nil, errWindowsRelayCommunityCommandsUnavailable
	}
	envelope, err := windowsRelayPlanJSONObject(request)
	if err != nil || len(envelope) != 2 || string(envelope["operation"]) != `"observe"` {
		return nil, errWindowsRelayCommunityCommandsUnavailable
	}
	now := time.Now().UnixMilli()
	if now <= 0 {
		return nil, errWindowsRelayCommunityCommandsUnavailable
	}
	verified, err := verifyWindowsRelayNativeHeadRequest(request, binding, secret, uint64(now))
	if err != nil || verified.command.Kind != "" || verified.operation != "" {
		return nil, errWindowsRelayCommunityCommandsUnavailable
	}
	view, err := readFloor(ctx)
	if err != nil || ctx.Err() != nil || !live() || time.Now().UnixMilli() >= int64(verified.deadline) ||
		view.floor.MinimumProtocol != 2 ||
		view.floor.Project != binding.Project || view.floor.Authority.RelayID != binding.RelayID ||
		view.floor.Authority.Generation != binding.Generation ||
		view.floor.Authority.Committed != verified.command.Head ||
		view.floor.Authority.Pending != nil || view.floor.Authority.GenesisAvailable != nil ||
		view.floor.Authority.Quarantined != nil || view.floor.Authority.Reset != nil {
		return nil, errWindowsRelayCommunityCommandsUnavailable
	}
	mac, err := windowsRelayHostFrameMAC(secret, verified.responseDomain, verified.fields)
	if err != nil || !live() || ctx.Err() != nil || time.Now().UnixMilli() >= int64(verified.deadline) {
		return nil, errWindowsRelayCommunityCommandsUnavailable
	}
	return json.Marshal(struct {
		MAC string `json:"mac"`
	}{hex.EncodeToString(mac)})
}
