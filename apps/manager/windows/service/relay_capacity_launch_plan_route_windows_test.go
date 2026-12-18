//go:build windows

package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsRelayNativePlanRouteRejectsMissingCorruptAndRetiredEvidence(t *testing.T) {
	lease, identity, _, _, owner := testWindowsRelayCapacityCommittedSchema(t)
	root := filepath.Dir(filepath.Dir(filepath.Dir(lease.control)))
	session := testWindowsRelayCapacityWaitSession(t, identity.record.Project)
	h := func(digit string) string { return strings.Repeat(digit, 64) }
	request := []byte(`{"operation":"capacity-launch-plan","nonce":"` + h("9") + `"}`)
	call := func(body []byte, artifact string) error {
		_, err := handleWindowsRelayNativePlanCall(context.Background(), session, body,
			func() bool { return true }, root, owner, artifact)
		return err
	}
	for _, body := range [][]byte{
		[]byte(`{"operation":"capacity-launch-plan","nonce":"` + h("9") + `","extra":true}`),
		[]byte(`{"operation":"capacity-launch-plan","operation":"capacity-launch-plan","nonce":"` + h("9") + `"}`),
		[]byte(`{"operation":"capacity-launch-plan","nonce":"0"}`),
	} {
		if err := call(body, testWindowsRelayCapacityServerArtifact); err == nil {
			t.Fatal("malformed plan request reached Host storage")
		}
	}
	if err := call(request, h("8")); err == nil {
		t.Fatal("foreign installed Server artifact received a plan")
	}
	if err := call(request, testWindowsRelayCapacityServerArtifact); err == nil {
		t.Fatal("missing selected plan received a launch plan")
	}
	selectedRoot, ok := windowsRelayCapacityProtectedRoot(lease.control, windowsRelayCapacitySelectedPlanRoot)
	if !ok || windowsRelayCapacityCreateRoot(selectedRoot, owner) != nil ||
		windowsRelayCapacityCreateProtected(filepath.Join(selectedRoot, windowsRelayCapacitySelectedPlanFile),
			owner, []byte(`{}`)) != nil {
		t.Fatal("could not create protected damaged selection fixture")
	}
	if err := call(request, testWindowsRelayCapacityServerArtifact); err == nil {
		t.Fatal("corrupt selected plan received a launch plan")
	}
	session.clear()
	if err := call(request, testWindowsRelayCapacityServerArtifact); err == nil {
		t.Fatal("retired exact-process session received a launch plan")
	}
}
