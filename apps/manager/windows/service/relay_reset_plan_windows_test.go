package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsRelayResetProposalPinsStoppedCurrentAndDetachedRooms(t *testing.T) {
	python := os.Getenv("PAWTALK_TEST_RELAY_AUTHORITY_PYTHON")
	manager := os.Getenv("PAWTALK_TEST_RELAY_PLAN_MANAGER_EXE")
	if python == "" || !filepath.IsAbs(manager) {
		t.Skip("requires native Python and a compiled disposable Manager CLI")
	}
	script, err := filepath.Abs("../../tests/manager_relay_worker_windows_fixture.py")
	if err != nil {
		t.Fatal(err)
	}
	for _, detached := range []bool{false, true} {
		t.Run(fmt.Sprintf("detached=%t", detached), func(t *testing.T) {
			root := windowsRelayQualifiedTestDirectory(t)
			control, room, state, floor := fixtureWindowsRelayResetPlan(t, root, detached)
			fixtureACL := func(windows.Handle) bool { return true }
			var captured windowsRelayResetOffer
			var wipe windowsRelayWipePreflight
			inspect := func(recheck func(windowsRelayInstalledPlanRequest, windowsRelayResetOffer) error, fenceName string) (windowsRelayResetProposal, error) {
				t.Helper()
				fence, err := windows.CreateFile(wide(filepath.Join(control, fenceName)), windows.GENERIC_READ|windows.GENERIC_WRITE, 0,
					nil, windows.OPEN_ALWAYS, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer windows.CloseHandle(fence)
				if contender, err := windows.CreateFile(wide(filepath.Join(control, fenceName)), windows.GENERIC_READ,
					windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0); err == nil {
					windows.CloseHandle(contender)
					t.Fatal("stop fence did not exclude a second prospective writer")
				}
				inherited, err := duplicateWindowsRelayRecoveryFence(fence)
				if err != nil {
					t.Fatal(err)
				}
				defer windows.CloseHandle(inherited)
				ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
				defer cancel()
				request, err := newWindowsRelayInstalledPlanRequest(root)
				if err != nil {
					t.Fatal(err)
				}
				command := exec.CommandContext(ctx, python, "-B", "-I", script, "reset-proposal-fixture", root, strconv.FormatUint(uint64(inherited), 10))
				command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(inherited)}}
				command.Env = append(os.Environ(), "PAWTALK_MANAGER_HOST="+manager, "PYTHONUTF8=1")
				command.Stderr = os.Stderr
				return exchangeWindowsRelayResetProposal(command, request, func(offer windowsRelayResetOffer) error {
					wipe, err = qualifyWindowsRelayRecoveryDiagnostics(ctx, fence, request, offer, fixtureACL, fixtureACL)
					if err != nil {
						return err
					}
					if captured.Plan != nil && qualifyWindowsRelayResetOffer(request, captured, fixtureACL, fixtureACL) == nil {
						t.Fatal("a previous peer response remained valid under a new private challenge")
					}
					captured = offer
					if recheck != nil {
						return recheck(request, offer)
					}
					return nil
				})
			}
			fence := "relay-windows-launch.lock"
			previous := strings.Repeat("b", 64)
			initial, err := inspect(nil, fence)
			if err != nil || initial.Mode != "new" || initial.PreviousGeneration != previous ||
				wipe != (windowsRelayWipePreflight{Status: "unavailable"}) {
				t.Fatalf("qualified reset proposal failed: %+v, %v", initial, err)
			}
			database := filepath.Join(room, "membership-v2.sqlite")
			fixtureWindowsRelayPlanWrite(t, database, []byte("read-only SQLite identity fixture"))
			repeated, err := inspect(nil, fence)
			if err != nil || repeated != initial || wipe != (windowsRelayWipePreflight{Status: "stopped-scope-verified"}) {
				t.Fatalf("exact retry changed the read-only proposal: %+v, %v", repeated, err)
			}
			wire, err := json.Marshal(windowsRelayRecoveryDiagnostics{windowsRelayResetProposal: initial, WipePreflight: wipe})
			if err != nil || !bytes.Contains(wire, []byte(`"wipePreflight":{"status":"stopped-scope-verified","executionAvailable":false}`)) {
				t.Fatalf("incorrect diagnostic projection: %s (%v)", wire, err)
			}
			if denied, err := inspect(nil, "wrong-launch.lock"); err == nil || denied.Proposal != "" {
				t.Fatal("a foreign stopped-room lease produced a proposal")
			}
			if denied, err := inspect(func(request windowsRelayInstalledPlanRequest, offer windowsRelayResetOffer) error {
				offer.Room.FileIndex = strings.Repeat("0", 16)
				return qualifyWindowsRelayResetOffer(request, offer, fixtureACL, fixtureACL)
			}, fence); err == nil || denied.Proposal != "" {
				t.Fatal("a foreign native qualification returned a proposal")
			}
			if denied, err := inspect(func(request windowsRelayInstalledPlanRequest, offer windowsRelayResetOffer) error {
				offer.RestoreOperation = strings.Repeat("0", 64)
				return qualifyWindowsRelayResetOffer(request, offer, fixtureACL, fixtureACL)
			}, fence); err == nil || denied.Proposal != "" {
				t.Fatal("a foreign restore operation returned a proposal")
			}
			if installed, err := os.ReadFile(filepath.Join(control, "installed.json")); err != nil || !bytes.Equal(installed, state) {
				t.Fatal("preview changed the installed room")
			}
			if authority, err := os.ReadFile(filepath.Join(control, "relay-recovery-floor.json")); err != nil || !bytes.Equal(authority, fixtureWindowsRelayPlanJSON(t, floor)) {
				t.Fatal("preview changed the protected authority")
			}
			if _, err := os.Lstat(filepath.Join(control, "relay-reset-operation.json")); !os.IsNotExist(err) {
				t.Fatal("preview created a mutating operation journal")
			}
			if entries, err := os.ReadDir(room); err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(database) {
				t.Fatal("preview changed the selected room")
			}
			if data, err := os.ReadFile(database); err != nil || !bytes.Equal(data, []byte("read-only SQLite identity fixture")) {
				t.Fatal("preview changed the verified SQLite file")
			}
			project := floor["project"].(string)
			journal := map[string]any{"schema": 1, "project": project, "volume": filepath.Base(room), "resume": false,
				"image": "ghcr.io/ilyarusskikh/pawtalk-server@sha256:" + strings.Repeat("d", 64), "previousRelayId": strings.Repeat("a", 64),
				"previousGeneration": previous, "relayId": strings.Repeat("a", 64), "generation": strings.Repeat("c", 64),
				"head": map[string]any{"revision": 1, "operation": strings.Repeat("7", 64), "digest": strings.Repeat("8", 64)}}
			if detached {
				journal["restoreOperation"] = strings.Repeat("1", 64)
			}
			journalPath := filepath.Join(control, "relay-reset-operation.json")
			fixtureWindowsRelayPlanWrite(t, journalPath, fixtureWindowsRelayPlanJSON(t, journal))
			if denied, err := inspect(nil, fence); err == nil || denied.Proposal != "" {
				t.Fatal("resumed an operation that had no saved original Windows consent")
			}
			var plan struct {
				InstalledSHA256 string `json:"installedSHA256"`
				ServerSHA256    string `json:"serverSHA256"`
			}
			if err := json.Unmarshal(captured.Plan, &plan); err != nil {
				t.Fatal(err)
			}
			handle, err := windows.CreateFile(wide(filepath.Join(control, fence)), windows.GENERIC_READ, 0,
				nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
			if err != nil {
				t.Fatal(err)
			}
			fenceIdentity, err := windowsRelayRetirementObject(handle, false)
			windows.CloseHandle(handle)
			if err != nil {
				t.Fatal(err)
			}
			witness := map[string]any{
				"fence": map[string]string{"volumeSerial": fmt.Sprintf("%08x", fenceIdentity.Volume), "fileIndex": fmt.Sprintf("%016x", fenceIdentity.File)},
				"room":  captured.Room, "installed": plan.InstalledSHA256, "server": plan.ServerSHA256,
			}
			journal["windowsConsent"] = map[string]any{"proposal": initial.Proposal, "witness": witness}
			witness["server"] = strings.Repeat("6", 64)
			fixtureWindowsRelayPlanWrite(t, journalPath, fixtureWindowsRelayPlanJSON(t, journal))
			if denied, err := inspect(nil, fence); err == nil || denied.Proposal != "" {
				t.Fatal("resumed an operation approved against different installed Server bytes")
			}
			witness["server"] = plan.ServerSHA256
			journalBytes := fixtureWindowsRelayPlanJSON(t, journal)
			fixtureWindowsRelayPlanWrite(t, journalPath, journalBytes)
			resumed, err := inspect(nil, fence)
			if err != nil || resumed.Mode != "resume" || resumed.PreviousGeneration != previous || resumed.Proposal == initial.Proposal ||
				wipe != (windowsRelayWipePreflight{Status: "unavailable"}) {
				t.Fatalf("exact pending reset was not independently identified: %+v, %v", resumed, err)
			}
			if saved, err := os.ReadFile(journalPath); err != nil || !bytes.Equal(saved, journalBytes) {
				t.Fatal("resuming a preview changed its reset journal")
			}
			authority := floor["authority"].(map[string]any)
			authority["generation"] = strings.Repeat("f", 64)
			delete(authority, "quarantined")
			fixtureWindowsRelayPlanWrite(t, filepath.Join(control, "relay-recovery-floor.json"), fixtureWindowsRelayPlanJSON(t, floor))
			if denied, err := inspect(nil, fence); err == nil || denied.Proposal != "" {
				t.Fatal("previous generation remained eligible after the Host Anchor advanced")
			}
		})
	}
}

func fixtureWindowsRelayResetPlan(t *testing.T, root string, detached bool) (string, string, []byte, map[string]any) {
	t.Helper()
	project := "pawtalk-012345abcdef"
	previous := strings.Repeat("b", 64)
	relayID := strings.Repeat("a", 64)
	archive := strings.Repeat("c", 64)
	control, volume := filepath.Join(root, "var", "lib", "pawtalk-manager"), project
	if detached {
		volume += "-restore-abcdef012345"
	}
	room := filepath.Join(root, "var", "lib", "pawtalk-data", volume)
	if err := os.MkdirAll(room, 0700); err != nil {
		t.Fatal(err)
	}
	fixtureWindowsRelayPlanWrite(t, room+".owner", []byte(project))
	version := "1.2.3"
	artifact := map[string]any{"name": "PawTalk.Server." + version + ".windows-x64.zip", "size": 1, "sha256": archive}
	image, imageDigest := "ghcr.io/ilyarusskikh/pawtalk-server", "sha256:"+strings.Repeat("d", 64)
	publication := time.Now().Unix()
	payload := fixtureWindowsRelayPlanJSON(t, map[string]any{"schema": 1, "component": "server", "repository": "IlyaRusskikh/PawTalk",
		"version": version, "channel": "preview", "publishedAt": publication, "expiresAt": publication + 3600,
		"apiProtocol": 2, "dataSchema": 2, "image": image, "digest": imageDigest, "windows": artifact})
	public, secret, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	trust := map[string]map[string]string{"server": {"fixture": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: key}))}}
	fixtureWindowsRelayPlanWrite(t, filepath.Join(root, "etc", "pawtalk", "trust.json"), fixtureWindowsRelayPlanJSON(t, trust))
	manifest := fixtureWindowsRelayPlanJSON(t, map[string]string{"keyId": "fixture", "payload": base64.StdEncoding.EncodeToString(payload),
		"signature": base64.StdEncoding.EncodeToString(ed25519.Sign(secret, payload))})
	state := map[string]any{"project": project, "volume": volume, "version": version, "windows": artifact, "identity": strings.Repeat("e", 64),
		"image": image + "@" + imageDigest, "dataSchema": 2, "serverManifest": string(manifest)}
	if detached {
		operation := strings.Repeat("1", 64)
		state["relayRoomRestoreOperation"] = operation
		directories, err := pinWindowsRelayLaunchDirectories(room)
		if err != nil {
			t.Fatal(err)
		}
		var info windows.ByHandleFileInformation
		err = windows.GetFileInformationByHandle(directories[len(directories)-1], &info)
		directories.close()
		if err != nil {
			t.Fatal(err)
		}
		marker := map[string]any{"schema": 1, "project": project, "volume": volume, "restoreOperation": operation,
			"volumeSerial": fmt.Sprintf("%08x", info.VolumeSerialNumber), "fileIndex": fmt.Sprintf("%016x", uint64(info.FileIndexHigh)<<32|uint64(info.FileIndexLow))}
		fixtureWindowsRelayPlanWrite(t, filepath.Join(control, volume+".relay-restore.json"), fixtureWindowsRelayPlanJSON(t, marker))
		receipt := map[string]any{"schema": 1, "phase": "complete", "project": project, "volume": volume, "image": state["image"],
			"archiveSha256": strings.Repeat("2", 64), "previousRelayId": relayID, "previousGeneration": previous, "restoreOperation": operation}
		fixtureWindowsRelayPlanWrite(t, filepath.Join(control, "relay-restore-receipt.json"), fixtureWindowsRelayPlanJSON(t, receipt))
	}
	installed := fixtureWindowsRelayPlanJSON(t, state)
	fixtureWindowsRelayPlanWrite(t, filepath.Join(control, "installed.json"), installed)
	floor := map[string]any{"schema": 2, "project": project, "minimumProtocol": 2, "authority": map[string]any{"relayId": relayID,
		"generation": previous, "pending": nil, "quarantined": true, "committed": map[string]any{"revision": 1, "operation": strings.Repeat("3", 64), "digest": strings.Repeat("4", 64)}}}
	fixtureWindowsRelayPlanWrite(t, filepath.Join(control, "relay-recovery-floor.json"), fixtureWindowsRelayPlanJSON(t, floor))
	fixtureWindowsRelayPlanWrite(t, filepath.Join(control, "relay-recovery-provisioned.json"),
		fixtureWindowsRelayPlanJSON(t, map[string]any{"schema": 1, "project": project}))
	work := filepath.Join(root, "opt", "pawtalk-server", version)
	files := map[string]string{}
	for _, name := range []string{"pawtalk-server.exe", "livekit-server.exe", "LICENSE", "THIRD_PARTY_NOTICES.md", "GO-LICENSE", "LIVEKIT-LICENSE", "GO-DEPENDENCIES-LICENSE"} {
		body := []byte("signed isolated fixture " + name)
		fixtureWindowsRelayPlanWrite(t, filepath.Join(work, name), body)
		files[name] = fixtureWindowsRelayPlanDigest(body)
	}
	fixtureWindowsRelayPlanWrite(t, filepath.Join(work, "verified.json"), fixtureWindowsRelayPlanJSON(t, map[string]any{"sha256": archive, "files": files}))
	return control, room, installed, floor
}
