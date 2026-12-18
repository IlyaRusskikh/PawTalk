//go:build windows

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsRelayCapacityProofConsumesSignedObservationOnHostFailure(t *testing.T) {
	h := func(value string) string { return strings.Repeat(value, 64) }
	project := "pawtalk-123456789abc"
	session := testWindowsRelayCapacityWaitSession(t, project)
	observation := []byte(`{"wireVersion":"2","f":{"revision":"1","operation":"` + h("7") +
		`","digest":"` + h("3") + `"},"schema":"EMPTY","s":null,"c":null}`)
	if !validWindowsRelayCapacityObservation(observation, session.binding) {
		t.Fatal("invalid test observation")
	}
	session.mu.Lock()
	session.capacityObserved = observation
	session.capacityObservedNonce = h("e")
	session.capacitySequence = 1
	session.capacitySeenAt = time.Now()
	session.mu.Unlock()
	request := windowsRelayCapacityProofRequest{Operation: "capacity-proof", Nonce: h("f"),
		ObservationNonce: h("e"), RuntimeInstanceID: session.runtimeID,
		CommandRevision: "2", CommandDigest: h("3"), OperationID: h("9")}
	mac, err := windowsRelayHostFrameMAC(session.secret, windowsRelayCapacityProofRequestDomain,
		windowsRelayCapacityProofRequestFields(request))
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(mac)
	raw, _ := json.Marshal(request)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	root := windowsRelayQualifiedTestDirectory(t)
	call := func() error {
		_, err := handleWindowsRelayNativeProof(context.Background(), session, raw,
			func() bool { return true }, root, user.User.Sid, h("a"))
		return err
	}
	if err := call(); err == nil || session.capacityObservedNonce != "" {
		t.Fatal("unqualified Host proof retained a reusable Server observation")
	}
	if err := call(); err == nil {
		t.Fatal("consumed observation was replayed")
	}
}
