//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

const (
	windowsRelayCutoverStopping uint32 = iota + 1
	windowsRelayCutoverStopUnverified
	windowsRelayCutoverOldStopped
	windowsRelayCutoverRestartUnverified
	windowsRelayCutoverCommunityRunning
)

// This read-only result reports a stable reason code, never a process ID,
// artifact path, key or protected authority value. A resident restart loses
// RAM detail but the retained cutover marker still reports quarantine.
func (owner *windowsRelayResidentOwner) capacityCutoverObservation(ctx context.Context) []byte {
	if owner == nil || ctx == nil || ctx.Err() != nil {
		return nil
	}
	status := "NO_CUTOVER_ATTEMPT"
	control := filepath.Join(owner.root, "var", "lib", "pawtalk-manager")
	if _, err := os.Lstat(filepath.Join(control, windowsRelayCapacityOperatorIntentFile)); err == nil {
		status = "OPERATOR_REQUESTED_RELAY_CLOSED"
	} else if !errors.Is(err, os.ErrNotExist) {
		status = "RELAY_CUTOVER_STATE_UNVERIFIED"
	}
	marker := filepath.Join(control, windowsRelayHostCutoverFilename)
	if _, err := os.Lstat(marker); err == nil {
		status = "RELAY_CUTOVER_INCOMPLETE"
	} else if !errors.Is(err, os.ErrNotExist) {
		status = "RELAY_CUTOVER_STATE_UNVERIFIED"
	}
	switch owner.capacityCutoverStatus.Load() {
	case windowsRelayCutoverStopping:
		status = "RELAY_OLD_SERVER_STOPPING"
	case windowsRelayCutoverStopUnverified:
		status = "RELAY_OLD_SERVER_STOP_UNVERIFIED"
	case windowsRelayCutoverOldStopped:
		status = "RELAY_OLD_SERVER_STOPPED"
	case windowsRelayCutoverRestartUnverified:
		status = "COMMUNITY_RESTART_UNVERIFIED"
	case windowsRelayCutoverCommunityRunning:
		status = "COMMUNITY_RUNNING_RELAY_QUARANTINED"
	}
	body, _ := json.Marshal(struct {
		Reason string `json:"reason"`
	}{status})
	return body
}
