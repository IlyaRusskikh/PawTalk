package relaypolicy

import (
	"strconv"
	"strings"
)

// DeviceEnvelopeV2Prefix is common to every durable device-mailbox event.
// It identifies replay policy, not the encrypted application event kind.
const DeviceEnvelopeV2Prefix = "e1e4a6c85f02"

// ParseDeviceEnvelopeV2ID returns the millisecond issue time of a canonical
// v2 wire ID. Own-device storage prefixes are stripped by the caller.
func ParseDeviceEnvelopeV2ID(id string) (int64, bool) {
	if len(id) != 64 || !strings.HasPrefix(id, DeviceEnvelopeV2Prefix) {
		return 0, false
	}
	for _, digit := range id {
		if !((digit >= '0' && digit <= '9') || (digit >= 'a' && digit <= 'f')) {
			return 0, false
		}
	}
	issued, err := strconv.ParseInt(id[len(DeviceEnvelopeV2Prefix):len(DeviceEnvelopeV2Prefix)+12], 16, 64)
	return issued, err == nil && issued > 0
}
