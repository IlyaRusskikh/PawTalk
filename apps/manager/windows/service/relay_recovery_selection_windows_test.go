package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestWindowsRelayRecoverySelectionAuthorizesOnlyAfterProof(t *testing.T) {
	fixture := "PAWTALK_TEST_WINDOWS_RELAY_SELECTION_WORKER"
	if mode := os.Getenv(fixture); mode != "" {
		if _, err := readWindowsRelayWorkerFrame(os.Stdin); err != nil {
			os.Exit(2)
		}
		body, _ := json.Marshal(windowsRelaySelectionOffer{Plan: json.RawMessage(`{}`), Volume: "fixture", Revision: 3})
		if err := writeWindowsRelayWorkerFrame(os.Stdout, body); err != nil {
			os.Exit(2)
		}
		if mode == "oversized" {
			binary.Write(os.Stdout, binary.BigEndian, uint32(windowsRelayRecoveryManifestLimit+1))
			os.Exit(0)
		}
		if err := writeWindowsRelayWorkerFrame(os.Stdout, bytes.Repeat([]byte("m"), 5000)); err != nil {
			os.Exit(2)
		}
		ack, err := readWindowsRelayWorkerFrame(os.Stdin)
		if err != nil || string(ack) != "verified" {
			os.Exit(3)
		}
		if mode == "failed-commit" {
			os.Exit(4)
		}
		os.Exit(0)
	}
	denied := errors.New("fixture verifier rejected candidate")
	for _, mode := range []string{"success", "denied", "oversized", "failed-commit"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWindowsRelayRecoverySelectionAuthorizesOnlyAfterProof$")
			command.Env = append(os.Environ(), fixture+"="+mode)
			verified := false
			err := exchangeWindowsRelayRecoverySelection(command, windowsRelayInstalledPlanRequest{}, func(offer windowsRelaySelectionOffer, manifest []byte) error {
				verified = true
				if offer.Volume != "fixture" || offer.Revision != 3 || !bytes.Equal(manifest, bytes.Repeat([]byte("m"), 5000)) {
					t.Error("unexpected proof passed to verifier")
				}
				if mode == "denied" {
					return denied
				}
				return nil
			})
			if verified != (mode != "oversized") || (err == nil) != (mode == "success") || (mode == "denied" && !errors.Is(err, denied)) {
				t.Fatalf("mode=%s verified=%t err=%v", mode, verified, err)
			}
		})
	}
}
