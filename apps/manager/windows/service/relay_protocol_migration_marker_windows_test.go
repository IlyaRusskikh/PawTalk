//go:build windows

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func testWindowsRelayMigrationMarker(kind windowsRelayMigrationKind) windowsRelayProtocolMigrationMarker {
	return windowsRelayProtocolMigrationMarker{Schema: 1, Kind: kind,
		Project: "pawtalk-aaaaaaaaaaaa", RelayID: strings.Repeat("1", 64),
		Generation: strings.Repeat("2", 64), ImageSHA256: strings.Repeat("3", 64),
		Predecessor:  windowsRelayAuthorityHead{Revision: 7, Operation: strings.Repeat("4", 64), Digest: strings.Repeat("5", 64)},
		Successor:    windowsRelayAuthorityHead{Revision: 8, Operation: strings.Repeat("6", 64), Digest: strings.Repeat("7", 64)},
		PolicyDigest: strings.Repeat("8", 64)}
}

func TestWindowsRelayMigrationMarkerBindsExactIntent(t *testing.T) {
	key := [32]byte{1, 2, 3}
	marker := testWindowsRelayMigrationMarker(windowsRelayDecisionMigration)
	raw, err := encodeWindowsRelayProtocolMigrationMarker(marker, key)
	if err != nil {
		t.Fatal(err)
	}
	read, err := decodeWindowsRelayProtocolMigrationMarker(raw, key)
	if err != nil || read.Successor != marker.Successor || read.Kind != marker.Kind {
		t.Fatalf("exact marker rejected: %v", err)
	}
	for name, changed := range map[string][]byte{
		"wrong image":     bytes.Replace(raw, []byte(strings.Repeat("3", 64)), []byte(strings.Repeat("9", 64)), 1),
		"wrong policy":    bytes.Replace(raw, []byte(strings.Repeat("8", 64)), []byte(strings.Repeat("9", 64)), 1),
		"wrong kind":      bytes.Replace(raw, []byte(`"decision"`), []byte(`"preaccept"`), 1),
		"duplicate field": bytes.Replace(raw, []byte(`"schema":1`), []byte(`"schema":1,"schema":1`), 1),
		"extra field":     bytes.Replace(raw, []byte(`"schema":1`), []byte(`"schema":1,"extra":1`), 1),
		"missing newline": bytes.TrimSuffix(raw, []byte{'\n'}),
	} {
		if _, err := decodeWindowsRelayProtocolMigrationMarker(changed, key); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	wrong := key
	wrong[0] ^= 0xff
	if _, err := decodeWindowsRelayProtocolMigrationMarker(raw, wrong); err == nil {
		t.Fatal("foreign Host key accepted")
	}
	marker.Successor.Revision++
	if _, err := encodeWindowsRelayProtocolMigrationMarker(marker, key); err == nil {
		t.Fatal("non-adjacent Host head accepted")
	}
}

func TestWindowsRelayMigrationMarkerWriteNeverReplacesIntent(t *testing.T) {
	if _, err := localWindowsRelaySystem(); err != nil {
		t.Skip("requires installed LocalSystem Manager and protected NTFS control directory")
	}
	root := windowsRelayQualifiedTestDirectory(t)
	control := filepath.Join(root, "control")
	if err := os.Mkdir(control, 0700); err != nil {
		t.Fatal(err)
	}
	lease := &windowsRelayHostOperationLease{file: windows.CurrentProcess(), control: control}
	key := [32]byte{1, 2, 3}
	marker := testWindowsRelayMigrationMarker(windowsRelayPreacceptMigration)
	if err := saveWindowsRelayProtocolMigrationMarkerHeld(lease, marker, key); err != nil {
		t.Fatal(err)
	}
	if err := saveWindowsRelayProtocolMigrationMarkerHeld(lease, marker, key); err != nil {
		t.Fatalf("exact retry rewrote or rejected marker: %v", err)
	}
	read, err := readWindowsRelayProtocolMigrationMarkerHeld(lease, marker.Kind, key)
	if err != nil || read == nil || read.Successor != marker.Successor {
		t.Fatalf("saved marker changed: %v", err)
	}
	marker.Successor.Digest = strings.Repeat("9", 64)
	if err := saveWindowsRelayProtocolMigrationMarkerHeld(lease, marker, key); err == nil {
		t.Fatal("different operation replaced durable migration intent")
	}
	read, err = readWindowsRelayProtocolMigrationMarkerHeld(lease, windowsRelayPreacceptMigration, key)
	if err != nil || read == nil || read.Successor.Digest == marker.Successor.Digest {
		t.Fatal("failed replacement changed retained marker")
	}
}
