//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
)

const windowsRelayCapacityLineageOperationDomain = "pawtalk/relay-capacity/native-lineage-operation/v1\x00"

// The native F lineage uses a 128-bit operation token. Derive it only from the
// persisted 256-bit operator operation; no second caller-selected ID exists.
func windowsRelayCapacityLineageOperation(operatorID string) (string, bool) {
	if !windowsRelayLaunchHex(operatorID, 64) {
		return "", false
	}
	raw, err := hex.DecodeString(operatorID)
	if err != nil || len(raw) != 32 {
		return "", false
	}
	frame := make([]byte, 0, len(windowsRelayCapacityLineageOperationDomain)+len(raw))
	frame = append(frame, windowsRelayCapacityLineageOperationDomain...)
	frame = append(frame, raw...)
	digest := sha256.Sum256(frame)
	result := hex.EncodeToString(digest[:16])
	return result, result != "00000000000000000000000000000000"
}
