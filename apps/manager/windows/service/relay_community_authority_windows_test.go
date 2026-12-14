package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestWindowsRelayCommunityAuthoritySessionRequiresExactRuntimeAndLivePeer(t *testing.T) {
	binding := windowsRelayWorkerBinding{Project: "pawtalk-123456789abc", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	runtimeID := strings.Repeat("d", 64)
	forwarded := 0
	session, err := newWindowsRelayCommunityAuthoritySession(runtimeID, binding, "",
		func(_ context.Context, request []byte, live func() bool) ([]byte, error) {
			if !live() || string(request) != `{"operation":"observe"}` {
				t.Fatal("foreign or dead authority request reached worker")
			}
			forwarded++
			return []byte(`{"mac":"` + strings.Repeat("f", 64) + `"}`), nil
		})
	if err != nil {
		t.Fatal(err)
	}
	defer session.clear()
	if _, err := session.handle(t.Context(), []byte(`{"operation":"observe"}`), func() bool { return true }); err == nil {
		t.Fatal("authority request was forwarded before exact bootstrap")
	}
	request := []byte(`{"operation":"bootstrap","runtimeInstanceID":"` + runtimeID + `"}`)
	reply, err := session.handle(t.Context(), request, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		SchemaVersion     string                    `json:"schemaVersion"`
		RuntimeInstanceID string                    `json:"runtimeInstanceID"`
		Binding           windowsRelayWorkerBinding `json:"binding"`
		Genesis           string                    `json:"genesis"`
		Secret            string                    `json:"secret"`
	}
	if json.Unmarshal(reply, &decoded) != nil || decoded.SchemaVersion != "1" ||
		decoded.RuntimeInstanceID != runtimeID || decoded.Binding != binding || decoded.Genesis != "" ||
		!windowsRelayLaunchHex(decoded.Secret, 64) || decoded.Secret == strings.Repeat("0", 64) {
		t.Fatal("incorrect ordinary Host bootstrap")
	}
	if _, err := session.handle(t.Context(), request, func() bool { return true }); err == nil {
		t.Fatal("same runtime received a second transport secret")
	}
	for _, altered := range [][]byte{
		bytes.Replace(request, []byte(runtimeID), []byte(strings.Repeat("e", 64)), 1),
		append(bytes.Clone(request[:len(request)-1]), []byte(`,"extra":true}`)...),
		[]byte(`{"runtimeInstanceID":"` + runtimeID + `","operation":"bootstrap"}`),
	} {
		if _, err := session.handle(t.Context(), altered, func() bool { return true }); err == nil {
			t.Fatal("accepted altered bootstrap")
		}
	}
	if _, err := session.handle(t.Context(), request, func() bool { return false }); err == nil {
		t.Fatal("released secret to dead peer")
	}
	answer, err := session.handle(t.Context(), []byte(`{"operation":"observe"}`), func() bool { return true })
	if err != nil || len(answer) == 0 || forwarded != 1 {
		t.Fatalf("signed request was not forwarded: %q, %v, calls=%d", answer, err, forwarded)
	}
	session.clear()
	if _, err := session.handle(t.Context(), request, func() bool { return true }); err == nil {
		t.Fatal("cleared session key was reused")
	}
}
