package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestStandaloneWindowsInstalledRelayCommandCannotInitializeCommunity(t *testing.T) {
	room := filepath.Join(t.TempDir(), "uninitialized-room")
	t.Setenv("PAWTALK_DATA_DIR", room)
	t.Setenv("PAWTALK_PUBLIC_IP", "127.0.0.1")
	t.Setenv("PAWTALK_STANDALONE_AUTO_MIGRATION", "true")
	for _, args := range [][]string{{standaloneWindowsInstalledRelayCommand}, {standaloneWindowsInstalledRelayCommand, "12", room, "{}", ""}} {
		if err := standalone(args); !errors.Is(err, errRelayHostObservationDenied) {
			t.Fatalf("unapproved installed command returned %v", err)
		}
		if _, err := os.Stat(room); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unapproved installed command changed the room: %v", err)
		}
	}
}
