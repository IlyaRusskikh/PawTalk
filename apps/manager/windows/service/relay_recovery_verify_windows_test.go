package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWindowsRelayRecoveryVerificationProcess(t *testing.T) {
	if len(os.Args) != 13 || os.Args[2] != "--" {
		return
	}
	behavior := os.Args[3]
	args := os.Args[4:]
	handle, err := strconv.ParseUint(args[0], 10, 64)
	if err != nil {
		os.Exit(2)
	}
	if _, err := windows.GetSecurityInfo(windows.Handle(handle), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		os.Exit(6)
	}
	directory := os.NewFile(uintptr(handle), "inherited-relay-candidate")
	names, err := directory.Readdirnames(-1)
	if err != nil || directory.Close() != nil || !reflect.DeepEqual(names, []string{"ciphertext"}) {
		os.Exit(3)
	}
	manifest, err := io.ReadAll(io.LimitReader(os.Stdin, 3))
	if err != nil || string(manifest) != "[]" || !filepath.IsAbs(args[1]) ||
		args[2] != filepath.Join(args[1], "retired.sqlite") ||
		!reflect.DeepEqual(args[3:9], []string{strings.Repeat("a", 64), strings.Repeat("b", 64), "4",
			strings.Repeat("c", 64), strings.Repeat("d", 64), strings.Repeat("e", 64)}) {
		os.Exit(4)
	}
	fmt.Print(windowsRelayRecoveryVerified)
	if behavior == "extra" {
		fmt.Print("extra\n")
	}
	if behavior == "failed" {
		os.Exit(5)
	}
	os.Exit(0)
}

func TestWindowsRelayRecoveryVerificationTransfersExactDirectory(t *testing.T) {
	candidate := t.TempDir()
	binding := windowsRelayWorkerBinding{RelayID: strings.Repeat("a", 64), Generation: strings.Repeat("b", 64)}
	payload := filepath.Join(candidate, "relay-payload-"+binding.RelayID+"-"+binding.Generation)
	if err := os.Mkdir(payload, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(payload, "ciphertext"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	canonical, err := filepath.EvalSymlinks(payload)
	if err != nil {
		t.Fatal(err)
	}
	candidate = filepath.Dir(canonical)
	directories, err := pinWindowsRelayLaunchDirectories(canonical)
	if err != nil {
		t.Fatal(err)
	}
	defer directories.close()
	for _, handle := range directories[len(directories)-2:] {
		if _, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION); err != nil {
			t.Fatalf("could not qualify candidate directory ACL: %v", err)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := windowsRelayRecoveryVerification{
		archiveSQLite: filepath.Join(candidate, "retired.sqlite"), revision: 4,
		operation: strings.Repeat("c", 64), authorityDigest: strings.Repeat("d", 64), sqliteDigest: strings.Repeat("e", 64),
		restoreOperation: strings.Repeat("f", 64), manifest: []byte("[]"),
	}
	for _, behavior := range []string{"exact", "extra", "failed"} {
		t.Run(behavior, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, exe, "-test.run=^TestWindowsRelayRecoveryVerificationProcess$", "--", behavior)
			err := exchangeWindowsRelayRecoveryVerification(command, directories[len(directories)-1], candidate, binding, checkpoint)
			if (err == nil) != (behavior == "exact") {
				t.Fatalf("unexpected worker verification result: %v", err)
			}
		})
	}
}

func TestWindowsRelayRestoreMarkerPinsExactCreatedCandidate(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	project := "pawtalk-012345abcdef"
	volume := project + "-restore-abcdef012345"
	control := filepath.Join(root, "control")
	candidate := filepath.Join(root, "data", volume)
	foreign := filepath.Join(root, "foreign", volume)
	for _, directory := range []string{control, candidate, foreign} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	directories, err := pinWindowsRelayLaunchDirectories(candidate)
	if err != nil {
		t.Fatal(err)
	}
	defer directories.close()
	room := directories[len(directories)-1]
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(room, &info); err != nil {
		t.Fatal(err)
	}
	operation := strings.Repeat("a", 64)
	index := uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow)
	body := fmt.Sprintf(`{"schema":1,"project":%q,"volume":%q,"restoreOperation":%q,"volumeSerial":"%08x","fileIndex":"%016x"}`,
		project, volume, operation, info.VolumeSerialNumber, index)
	path := filepath.Join(control, volume+".relay-restore.json")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	// The real native transaction pins are used here. ACL qualification for a
	// disposable elevated Windows installation is exercised separately.
	authorize := func(windows.Handle) bool { return true }
	marker, parents, err := pinWindowsRelayRestoreMarker(control, candidate, room, project, operation, authorize)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("marker cannot change while pinned", func(t *testing.T) {
		if err := os.WriteFile(path, []byte(body), 0600); err == nil {
			t.Fatal("pinned marker accepted a write")
		}
		if err := os.Rename(path, path+".retired"); err == nil {
			t.Fatal("pinned marker accepted a rename")
		}
	})
	if err := marker.Close(); err != nil {
		t.Fatal(err)
	}
	parents.close()
	t.Run("pinned control ACLs are required", func(t *testing.T) {
		checks := 0
		denyControl := func(handle windows.Handle) bool {
			checks++
			_, isMarker := windowsRelayFinalLaunchPath(handle, path, false)
			return isMarker
		}
		if _, _, err := pinWindowsRelayRestoreMarker(control, candidate, room, project, operation, denyControl); err == nil || checks != 2 {
			t.Fatalf("marker under unqualified control was accepted: %v (checks %d)", err, checks)
		}
	})
	t.Run("same-name replacement", func(t *testing.T) {
		replacement, err := pinWindowsRelayLaunchDirectories(foreign)
		if err != nil {
			t.Fatal(err)
		}
		defer replacement.close()
		if _, _, err := pinWindowsRelayRestoreMarker(control, foreign, replacement[len(replacement)-1], project, operation, authorize); err == nil {
			t.Fatal("marker accepted a different directory with the same volume name")
		}
	})
	for _, variant := range []struct{ name, body, operation string }{
		{"foreign operation", body, strings.Repeat("b", 64)},
		{"unknown field", body[:len(body)-1] + `,"extra":true}`, operation},
		{"duplicate field", body[:len(body)-1] + `,"schema":1}`, operation},
		{"oversized marker", body + strings.Repeat(" ", windowsRelayRestoreMarkerLimit), operation},
	} {
		t.Run(variant.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(variant.body), 0600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := pinWindowsRelayRestoreMarker(control, candidate, room, project, variant.operation, authorize); err == nil {
				t.Fatal("invalid restore marker was accepted")
			}
		})
	}
	t.Run("managed control marker and parent DACL", func(t *testing.T) {
		if !windows.GetCurrentProcessToken().IsElevated() {
			t.Skip("requires elevated changes to disposable control ACLs")
		}
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if err := applySecurity(control, "GRGX"); err != nil {
			t.Fatal(err)
		}
		if err := applySecurity(path, "GRGX"); err != nil {
			t.Fatal(err)
		}
		for _, target := range []string{control, path} {
			handle, err := windows.CreateFile(wide(target), windows.READ_CONTROL, windows.FILE_SHARE_READ,
				nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
			if err != nil {
				t.Fatalf("open managed control ACL %s: %v", target, err)
			}
			qualified := windowsRelayRegistrationAnchorSecurity(handle)
			details := ""
			if !qualified {
				descriptor, descriptorErr := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
					windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
				if descriptorErr != nil {
					details = fmt.Sprintf("security descriptor: %v", descriptorErr)
				} else {
					owner, _, ownerErr := descriptor.Owner()
					controlBits, _, controlErr := descriptor.Control()
					dacl, _, daclErr := descriptor.DACL()
					details = fmt.Sprintf("ownerAdmin=%t ownerSystem=%t ownerErr=%v protected=%t controlErr=%v daclErr=%v",
						owner != nil && owner.IsWellKnown(windows.WinBuiltinAdministratorsSid),
						owner != nil && owner.IsWellKnown(windows.WinLocalSystemSid), ownerErr,
						controlBits&windows.SE_DACL_PROTECTED != 0, controlErr, daclErr)
					if dacl != nil {
						details += fmt.Sprintf(" aceCount=%d", dacl.AceCount)
						for index := uint32(0); index < uint32(dacl.AceCount); index++ {
							var ace *windows.ACCESS_ALLOWED_ACE
							if err := windows.GetAce(dacl, index, &ace); err == nil && ace != nil {
								sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
								details += fmt.Sprintf(" ace%d=(type=%d flags=%#x mask=%#x admin=%t system=%t local=%t)",
									index, ace.Header.AceType, ace.Header.AceFlags, ace.Mask,
									sid.IsWellKnown(windows.WinBuiltinAdministratorsSid), sid.IsWellKnown(windows.WinLocalSystemSid),
									sid.IsWellKnown(windows.WinLocalServiceSid))
							}
						}
					}
				}
			}
			windows.CloseHandle(handle)
			if !qualified {
				t.Fatalf("managed control ACL is not qualified: %s (%s)", target, details)
			}
		}
		marker, parents, err := pinWindowsRelayRestoreMarker(control, candidate, room, project, operation, windowsRelayRegistrationAnchorSecurity)
		if err != nil {
			t.Fatalf("Manager-control marker should be readable by LocalService: %v", err)
		}
		marker.Close()
		parents.close()
		if err := applySecurity(path, "0x1301bf"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := pinWindowsRelayRestoreMarker(control, candidate, room, project, operation, windowsRelayRegistrationAnchorSecurity); err == nil {
			t.Fatal("marker writeable by LocalService accepted")
		}
	})
}

func TestWindowsRelayRecoveryVerifiesPrivateImportWithCompiledServer(t *testing.T) {
	python := os.Getenv("PAWTALK_TEST_RELAY_AUTHORITY_PYTHON")
	fixtureExe := os.Getenv("PAWTALK_TEST_RELAY_SERVER_BOOTSTRAP_EXE")
	serverExe := os.Getenv("PAWTALK_TEST_RELAY_RECOVERY_SERVER_EXE")
	if python == "" || fixtureExe == "" || serverExe == "" {
		t.Skip("requires native Python, the Server test executable and a compiled Server CLI")
	}
	if !filepath.IsAbs(fixtureExe) || filepath.Base(fixtureExe) != "pawtalk-relay-bootstrap-server.exe" ||
		!filepath.IsAbs(serverExe) || filepath.Base(serverExe) != "pawtalk-relay-recovery-server.exe" {
		t.Fatal("invalid isolated Server executable paths")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(root, "recovery-source")
	install := filepath.Join(root, "recovery-installation")
	for _, path := range []string{source, install} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	run := func(exe string, args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		defer cancel()
		if output, err := exec.CommandContext(ctx, exe, args...).CombinedOutput(); err != nil {
			t.Fatalf("prepare stopped candidate: %v\n%s", err, output)
		}
	}
	run(fixtureExe, "-test.run=^TestWindowsRelayRecoveryCandidateFixture$", "--", source)
	nativeFixture, err := filepath.Abs("../../tests/manager_windows_relay_candidate_test.py")
	if err != nil {
		t.Fatal(err)
	}
	run(python, "-B", "-I", nativeFixture, "import-server-fixture", install, filepath.Join(source, "room"))

	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var expected struct {
		RelayID, GenerationID, SQLiteSHA256 string
		Head                                windowsRelayFixtureCheckpoint
		Attachments                         []struct{ ID string }
	}
	proof := read(filepath.Join(source, "expected.json"))
	var manifest struct{ Attachments json.RawMessage }
	if err := json.Unmarshal(proof, &expected); err != nil || len(expected.Attachments) != 1 {
		t.Fatalf("invalid isolated checkpoint fixture: %v", err)
	}
	if err := json.Unmarshal(proof, &manifest); err != nil {
		t.Fatal(err)
	}
	project := "pawtalk-012345abcdef"
	volume := project + "-restore-abcdef012345"
	data := filepath.Join(install, "var", "lib", "pawtalk-data")
	candidate := filepath.Join(data, volume)
	binding := windowsRelayWorkerBinding{Project: project, RelayID: expected.RelayID, Generation: expected.GenerationID}
	payload := filepath.Join(candidate, "relay-payload-"+binding.RelayID+"-"+binding.Generation)
	ciphertext := filepath.Join(payload, expected.Attachments[0].ID)
	if len(ciphertext) <= 260 {
		t.Fatal("fixture does not exercise a long ciphertext path")
	}
	body := read(ciphertext)
	checkpoint := windowsRelayRecoveryVerification{
		archiveSQLite: filepath.Join(source, "retired.sqlite"), revision: int64(expected.Head.Revision),
		operation: expected.Head.Operation, authorityDigest: expected.Head.Digest, sqliteDigest: expected.SQLiteSHA256,
		restoreOperation: strings.Repeat("a", 64), manifest: manifest.Attachments,
	}
	control := filepath.Join(install, "var", "lib", "pawtalk-manager")
	selection := filepath.Join(control, "runtime.json")
	currentRoom := filepath.Join(data, project, "state.json")
	candidateDB := filepath.Join(candidate, "membership-v2.sqlite")
	original := map[string][]byte{
		selection: read(selection), currentRoom: read(currentRoom), candidateDB: read(candidateDB),
		checkpoint.archiveSQLite:                             read(checkpoint.archiveSQLite),
		filepath.Join(control, volume+".relay-restore.json"): read(filepath.Join(control, volume+".relay-restore.json")),
	}
	if string(read(candidate+".owner")) != project {
		t.Fatal("private import did not publish its volume owner")
	}
	verify := func(t *testing.T, details windowsRelayRecoveryVerification, want bool) {
		t.Helper()
		directories, err := pinWindowsRelayLaunchDirectories(payload)
		if err != nil {
			t.Fatal(err)
		}
		defer directories.close()
		// The Python fixture is intentionally current-user/no SCM, so use
		// real file pins with ACL admission confined to the elevated test.
		owner, ownerParents, err := pinWindowsRelayRestoreOwner(candidate, project, func(windows.Handle) bool { return true })
		if err != nil {
			if want {
				t.Fatalf("compiled recovery owner: %v", err)
			}
			return
		}
		defer ownerParents.close()
		defer owner.Close()
		marker, parents, err := pinWindowsRelayRestoreMarker(control, candidate, directories[len(directories)-2],
			project, details.restoreOperation, func(windows.Handle) bool { return true })
		if err != nil {
			if want {
				t.Fatalf("compiled recovery marker: %v", err)
			}
			return
		}
		defer parents.close()
		defer marker.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, serverExe, "relay-recovery-verify-windows")
		command.Dir = filepath.Dir(serverExe)
		command.Env = []string{}
		err = exchangeWindowsRelayRecoveryVerification(command, directories[len(directories)-1], candidate, binding, details)
		if (err == nil) != want {
			t.Fatalf("compiled recovery verifier: got %v, success expected: %v", err, want)
		}
	}
	t.Run("exact checkpoint and imported payload", func(t *testing.T) { verify(t, checkpoint, true) })
	t.Run("incomplete owner publication", func(t *testing.T) {
		path := candidate + ".owner"
		if err := os.Rename(path, path+".fixture"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.Rename(path+".fixture", path); err != nil {
				t.Error(err)
			}
		})
		verify(t, checkpoint, false)
	})
	t.Run("different restore operation", func(t *testing.T) {
		other := checkpoint
		other.restoreOperation = strings.Repeat("b", 64)
		verify(t, other, false)
	})
	t.Run("different local authority revision", func(t *testing.T) {
		other := checkpoint
		other.revision++
		verify(t, other, false)
	})
	t.Run("checkpoint omits a published file", func(t *testing.T) {
		other := checkpoint
		other.manifest = []byte("[]")
		verify(t, other, false)
	})
	t.Run("modified imported ciphertext", func(t *testing.T) {
		if err := os.WriteFile(ciphertext, bytes.Repeat([]byte{'x'}, len(body)), 0600); err != nil {
			t.Fatal(err)
		}
		verify(t, checkpoint, false)
		if err := os.WriteFile(ciphertext, body, 0600); err != nil {
			t.Fatal(err)
		}
		verify(t, checkpoint, true)
	})
	for path, before := range original {
		if !bytes.Equal(read(path), before) {
			t.Fatalf("private verification modified %s", filepath.Base(path))
		}
	}
}

func TestWindowsRelayRecoveryVerifyProtectsExtendedPayloadACL(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("actual Windows payload DACL requires an elevated disposable runner")
	}
	root := filepath.Join(t.TempDir(), strings.Repeat("x", 52))
	candidate := filepath.Join(root, "var", "lib", "pawtalk-data", "pawtalk-012345abcdef-restore-abcdef012345")
	if err := os.MkdirAll(candidate, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".pawtalk-manager-root"), []byte("pawtalk-manager-v1"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := secureTree(candidate); err != nil {
		t.Fatalf("protect disposable candidate: %v", err)
	}
	payload := filepath.Join(candidate, "relay-payload-"+strings.Repeat("a", 64)+"-"+strings.Repeat("b", 64))
	if len(payload) <= 260 {
		t.Fatal("expected a payload directory beyond MAX_PATH")
	}
	extended := "\\\\?\\" + payload
	if err := os.Mkdir(extended, 0700); err != nil {
		t.Fatal(err)
	}
	qualified := func(path string) bool {
		t.Helper()
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			t.Fatal(err)
		}
		handle, err := windows.CreateFile(name, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
			windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(handle)
		return windowsRelayPlanDataOwnerSecurity(handle)
	}
	if !qualified(candidate) || qualified(extended) {
		t.Fatal("ordinary inheritance unexpectedly satisfied the payload DACL requirement")
	}
	if err := secureTree(extended); err != nil {
		t.Fatalf("protect the empty extended payload directory: %v", err)
	}
	if !qualified(extended) {
		t.Fatal("explicitly protected extended directory did not satisfy the verifier's DACL requirement")
	}
}
