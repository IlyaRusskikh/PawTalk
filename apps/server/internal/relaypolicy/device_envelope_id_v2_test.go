package relaypolicy

import (
	"strings"
	"testing"
)

func TestParseDeviceEnvelopeV2ID(t *testing.T) {
	id := DeviceEnvelopeV2Prefix + "019b7c77f800" + strings.Repeat("a", 40)
	issued, ok := ParseDeviceEnvelopeV2ID(id)
	if !ok || issued != 1767319795712 {
		t.Fatalf("parse = %d, %t", issued, ok)
	}
	for _, invalid := range []string{
		strings.Repeat("0", 64), strings.ToUpper(id), id[:63],
		DeviceEnvelopeV2Prefix + strings.Repeat("0", 52),
	} {
		if _, ok := ParseDeviceEnvelopeV2ID(invalid); ok {
			t.Fatalf("accepted invalid id %q", invalid)
		}
	}
}

func TestDeviceEnvelopeV2BrokerNamespaceDoesNotOverlapLegacy(t *testing.T) {
	scope := FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	id := DeviceEnvelopeV2Prefix + "019b7c77f800" + strings.Repeat("a", 40)
	key := DeviceEnvelopeKey{SenderID: "sender", SenderDeviceID: "device", EnvelopeID: id}
	if got := deviceEnvelopeBrokerKey(scope, key); !strings.HasPrefix(got, "v2-") || len(got) != 67 {
		t.Fatalf("v2 broker key = %q", got)
	}
	key.EnvelopeID = OwnDeviceEnvelopePrefix + id
	if got := deviceEnvelopeBrokerKey(scope, key); !strings.HasPrefix(got, "v2-") {
		t.Fatalf("own-device v2 broker key = %q", got)
	}
	key.EnvelopeID = strings.Repeat("c", 64)
	if got := deviceEnvelopeBrokerKey(scope, key); strings.HasPrefix(got, "v2-") || len(got) != 64 {
		t.Fatalf("legacy broker key = %q", got)
	}
}
