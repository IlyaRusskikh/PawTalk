//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsProtectedResetServerPeerRejectsUnboundedOrUnprivilegedLaunch(t *testing.T) {
	root := windowsRelayQualifiedTestDirectory(t)
	room := filepath.Join(root, "var", "lib", "pawtalk-data", "pawtalk-012345abcdef")
	binding := strings.Repeat("a", 64)
	digest := sha256.Sum256([]byte("fixture installed Server"))
	called := false
	use := func(io.Writer, io.Reader) error { called = true; return nil }
	for name, check := range map[string]func() error{
		"unbounded context": func() error {
			return withVerifiedWindowsRelayProtectedResetServerPeer(context.Background(), root, room, "1.2.3", binding, digest, windows.Handle(1), windows.Handle(2), use)
		},
		"invalid binding": func() error {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			return withVerifiedWindowsRelayProtectedResetServerPeer(ctx, root, room, "1.2.3", "wrong", digest, windows.Handle(1), windows.Handle(2), use)
		},
		"foreign room": func() error {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			return withVerifiedWindowsRelayProtectedResetServerPeer(ctx, root, filepath.Join(root, "other", "room"), "1.2.3", binding, digest, windows.Handle(1), windows.Handle(2), use)
		},
		"missing fence": func() error {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			return withVerifiedWindowsRelayProtectedResetServerPeer(ctx, root, room, "1.2.3", binding, digest, 0, windows.Handle(2), use)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if check() == nil || called {
				t.Fatal("launched without exact stopped SYSTEM authority")
			}
		})
	}
}

func TestWindowsProtectedResetSupervisorRequiresStoppedFence(t *testing.T) {
	root := windowsRelayQualifiedTestDirectory(t)
	verify, close, err := openWindowsRelayProtectedResetStoppedVerifier(root, 0)
	if err == nil || verify != nil || close != nil {
		t.Fatal("accepted missing stopped Server fence")
	}
	var owner *windowsRelayResidentOwner
	if phase, err := owner.drivePreparedProtectedReset(t.Context(), strings.Repeat("a", 64), func() bool { return true }); err == nil || phase != 0 {
		t.Fatal("nil resident authority drove reset")
	}
}

func TestWindowsProtectedResetBootstrapRequiresDenyPolicyAndRetirement(t *testing.T) {
	scope := windowsRelayProtectedResetScope{Project: "pawtalk-" + strings.Repeat("1", 12), RelayID: strings.Repeat("2", 64),
		PreviousGeneration: strings.Repeat("3", 64), Generation: strings.Repeat("4", 64), RuntimeID: strings.Repeat("5", 32),
		PreviousHead: windowsRelayDenyTransitionHead{Revision: 7, Operation: strings.Repeat("6", 64), Digest: strings.Repeat("7", 64)},
		Head:         windowsRelayDenyTransitionHead{Revision: 1, Operation: strings.Repeat("8", 64), Digest: strings.Repeat("9", 64)},
		PolicyDigest: strings.Repeat("a", 64), Proposal: strings.Repeat("b", 64)}
	if _, _, err := newWindowsRelayProtectedResetBootstrap(scope, "", "missing"); err == nil {
		t.Fatal("accepted missing retirement receipt")
	}
	config, secret, err := newWindowsRelayProtectedResetBootstrap(scope, "", strings.Repeat("c", 64))
	if err != nil || secret == [32]byte{} {
		t.Fatal("protected bootstrap unavailable", err)
	}
	defer clear(secret[:])
	raw, err := encodeWindowsRelayProtectedResetBootstrap(config)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := windowsRelayPlanJSONObject(raw)
	if err != nil || len(fields) != 8 || !windowsRelayResetExactObject(fields["denyPolicy"], "protocol", "previousHead", "policyDigest") ||
		!windowsRelayResetExactObject(fields["head"], "revision", "operation", "digest") {
		t.Fatal("bootstrap omitted protected policy contract")
	}
	config.DenyPolicy.Protocol = 0
	if _, err := encodeWindowsRelayProtectedResetBootstrap(config); err == nil {
		t.Fatal("accepted legacy bootstrap")
	}
	for _, protocol := range []int{4, 5, 6} {
		config.DenyPolicy.Protocol = protocol
		if _, err := encodeWindowsRelayProtectedResetBootstrap(config); err != nil {
			t.Fatalf("rejected qualified protocol %d bootstrap: %v", protocol, err)
		}
	}
	config.DenyPolicy.Protocol = 7
	if _, err := encodeWindowsRelayProtectedResetBootstrap(config); err == nil {
		t.Fatal("accepted unknown reset worker protocol")
	}
}
