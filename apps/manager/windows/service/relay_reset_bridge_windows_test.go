package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestWindowsRelayResetBridgeRejectsMalformedServerFrames(t *testing.T) {
	mac := strings.Repeat("a", 64)
	for _, test := range []struct {
		name, frames string
	}{
		{"completion before isolation", `{"operation":"complete","mac":"` + mac + `"}` + "\n"},
		{"unknown operation", `{"operation":"retry","mac":"` + mac + `"}` + "\n"},
		{"duplicate field", `{"operation":"isolated","operation":"isolated","mac":"` + mac + `"}` + "\n"},
		{"missing mac", `{"operation":"isolated"}` + "\n"},
		{"oversized frame", strings.Repeat("x", windowsRelayResetPeerFrameLimit+1) + "\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var toHost, toServer bytes.Buffer
			if _, err := bridgeWindowsRelayResetPeers(&toHost, bytes.NewReader(nil), &toServer,
				strings.NewReader(test.frames), func() (string, error) { return mac, nil }); err == nil || toHost.Len() != 0 {
				t.Fatal("malformed stopped Server frame reached the Host worker")
			}
		})
	}
}

func TestWindowsRelayResetBridgeRequiresRetirementProofBeforeHostMAC(t *testing.T) {
	mac := strings.Repeat("a", 64)
	var hostReplies, toHost, toServer bytes.Buffer
	for _, reply := range []string{`{"ready":true}`, `{"mac":"` + mac + `"}`} {
		if err := writeWindowsRelayWorkerFrame(&hostReplies, []byte(reply)); err != nil {
			t.Fatal(err)
		}
	}
	server := `{"operation":"isolated","mac":"` + mac + `"}` + "\n" +
		`{"operation":"reset","request":{}}` + "\n"
	operations, err := bridgeWindowsRelayResetPeers(&toHost, &hostReplies, &toServer,
		strings.NewReader(server), func() (string, error) { return mac, nil })
	if err == nil || strings.Join(operations, ",") != "isolated,reset" || toServer.String() != "{\"ready\":true}\n" {
		t.Fatalf("unverified Host MAC crossed the reset bridge: %v, %v, %q", operations, err, toServer.String())
	}
}

func TestWindowsRelayResetBridgeRejectsInvalidRetirementReceipt(t *testing.T) {
	mac := strings.Repeat("a", 64)
	var hostReplies, toHost, toServer bytes.Buffer
	if err := writeWindowsRelayWorkerFrame(&hostReplies, []byte(`{"operation":"verify-retirement"}`)); err != nil {
		t.Fatal(err)
	}
	server := `{"operation":"isolated","mac":"` + mac + `"}` + "\n"
	if _, err := bridgeWindowsRelayResetPeers(&toHost, &hostReplies, &toServer,
		strings.NewReader(server), func() (string, error) { return "invalid", nil }); err == nil || toServer.Len() != 0 {
		t.Fatal("invalid retirement digest was returned to the Server worker")
	}
}
