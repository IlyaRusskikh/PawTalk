package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

func TestWindowsRelaySCMRegistrationRequiresExactServerAndSID(t *testing.T) {
	root := filepath.Join(t.TempDir(), "PawTalk Test")
	launcher := filepath.Join(t.TempDir(), "PawTalk Manager.exe")
	expected := mgr.Config{
		ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
		ServiceStartName: `NT AUTHORITY\LocalService`,
		BinaryPathName:   windows.ComposeCommandLine([]string{launcher, "--service", "server", root}),
		SidType:          windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}
	if err := verifyWindowsRelayServiceConfig(expected, launcher, root); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		change func(*mgr.Config)
	}{
		{"pre-SID installation", func(config *mgr.Config) { config.SidType = windows.SERVICE_SID_TYPE_NONE }},
		{"wrong account", func(config *mgr.Config) { config.ServiceStartName = "LocalSystem" }},
		{"other root", func(config *mgr.Config) {
			config.BinaryPathName = windows.ComposeCommandLine([]string{launcher, "--service", "server", root + "-other"})
		}},
		{"Manager maintenance command", func(config *mgr.Config) {
			config.BinaryPathName = windows.ComposeCommandLine([]string{launcher, "--service", "manager", root})
		}},
		{"additional argument", func(config *mgr.Config) { config.BinaryPathName += " extra" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := expected
			test.change(&config)
			if err := verifyWindowsRelayServiceConfig(config, launcher, root); !errors.Is(err, errWindowsRelayServiceConfiguration) {
				t.Fatalf("unexpected Relay service qualification: %v", err)
			}
		})
	}
}

func TestWindowsRelayBootstrapNativeChild(t *testing.T) {
	if len(os.Args) < 6 || os.Args[len(os.Args)-5] != "--" {
		return
	}
	args := os.Args[len(os.Args)-4:]
	parse := func(value string) uint64 {
		parsed, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	inherited := windows.Handle(parse(args[0]))
	notInherited := windows.Handle(parse(args[1]))
	parent := uint32(parse(args[2]))
	report := args[3]
	if stdin, _ := windows.GetStdHandle(windows.STD_INPUT_HANDLE); stdin == inherited {
		t.Fatal("Relay bootstrap unexpectedly uses stdin")
	}
	if inherited == 0 || filepath.Base(report) != "launch-report" {
		t.Fatal("invalid isolated fixture arguments")
	}
	// The parent checks its own decoy event was not signaled. A number reused
	// inside the child cannot make the parent's unrelated resource accessible.
	_ = windows.SetEvent(notInherited)
	reader := os.NewFile(uintptr(inherited), "test capability handle")
	defer reader.Close()
	frame, err := io.ReadAll(io.LimitReader(reader, 65))
	if err != nil || len(frame) != 64 || string(frame[:8]) != windowsRelayBootstrapMagic {
		t.Fatal("invalid native bootstrap frame", err)
	}
	manager := windows.Handle(binary.BigEndian.Uint64(frame[8:16]))
	defer windows.CloseHandle(manager)
	pid, err := windows.GetProcessId(manager)
	if err != nil || pid != parent {
		t.Fatalf("manager process capability points to PID %d, expected %d: %v", pid, parent, err)
	}
	state, err := windows.WaitForSingleObject(manager, 0)
	if err != nil || state != uint32(windows.WAIT_TIMEOUT) {
		t.Fatalf("manager process capability is not live: %d, %v", state, err)
	}
	if err := os.WriteFile(report, frame[16:], 0600); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsRelayBootstrapUsesOnlyExplicitHandlesAndSuspendedStart(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	descriptor, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;GA;;;" + sid + ")")
	if err != nil {
		t.Fatal(err)
	}
	attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	decoy, err := windows.CreateEvent(&attributes, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(decoy)
	temporary := t.TempDir()
	report := filepath.Join(temporary, "launch-report")
	image := executable()
	if fixture := os.Getenv("PAWTALK_TEST_RELAY_SERVER_BOOTSTRAP_EXE"); fixture != "" {
		if !filepath.IsAbs(fixture) || filepath.Base(fixture) != "pawtalk-relay-bootstrap-server.exe" {
			t.Fatal("invalid disposable Server test executable")
		}
		image = fixture
	}
	child, err := createWindowsRelaySuspendedChild(image, func(inherited windows.Handle) []string {
		return []string{"-test.run=^TestWindowsRelayBootstrapNativeChild$", "--",
			fmt.Sprint(inherited), fmt.Sprint(decoy), strconv.Itoa(os.Getpid()), report}
	}, temporary, nil, 0, descriptor)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if child.process.Process != 0 {
			_ = windows.TerminateProcess(child.process.Process, 1)
		}
		child.close()
	})
	for _, object := range []windows.Handle{child.process.Process, child.process.Thread} {
		actual, err := windows.GetSecurityInfo(object, windows.SE_KERNEL_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil || !windowsRelayProcessSecurityMatches(actual, user.User.Sid) {
			t.Fatalf("initial process or primary thread lacked the requested protected access list: %v", err)
		}
	}
	if _, err := os.Stat(report); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("suspended child published before bootstrap: %v", err)
	}
	secret := [32]byte{12, 34}
	nonce := strings.Repeat("ab", 16)
	if err := child.resume(windowsRelayPipePrefix+nonce, secret); err != nil {
		t.Fatal(err)
	}
	if err := child.resume(windowsRelayPipePrefix+nonce, secret); !errors.Is(err, errWindowsRelayBootstrap) {
		t.Fatalf("second bootstrap was accepted: %v", err)
	}
	if state, err := windows.WaitForSingleObject(child.process.Process, uint32((4*time.Second)/time.Millisecond)); err != nil || state != windows.WAIT_OBJECT_0 {
		t.Fatalf("isolated child did not finish: %d, %v", state, err)
	}
	var exit uint32
	if err := windows.GetExitCodeProcess(child.process.Process, &exit); err != nil || exit != 0 {
		t.Fatalf("isolated child exit: %d, %v", exit, err)
	}
	if signaled, err := windows.WaitForSingleObject(decoy, 0); err != nil || signaled != uint32(windows.WAIT_TIMEOUT) {
		t.Fatalf("unrelated inheritable handle crossed the allowlist: %d, %v", signaled, err)
	}
	data, err := os.ReadFile(report)
	expected, _ := hex.DecodeString(nonce)
	expected = append(expected, secret[:]...)
	if err != nil || !bytes.Equal(data, expected) {
		t.Fatalf("bootstrap payload did not reach the exact child: %v", err)
	}
}
